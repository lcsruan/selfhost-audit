#!/usr/bin/env python3
"""Local, read-only selfhost-audit. Python 3.10+."""
import argparse
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import time

LEVELS = ("high", "medium", "low", "info")
STATEFUL = re.compile(
    r"(?:^|[_.-])(?:postgres(?:ql)?|mysql|mariadb|mongo(?:db)?|redis|immich(?:-server)?|"
    r"nextcloud|vaultwarden|gitea|forgejo|paperless|jellyfin|plex|home-?assistant)(?:$|[_.-])", re.I)
SECRET = re.compile(r"(?:password|passwd|secret|token|api[_-]?key|private[_-]?key|uuid)$", re.I)
NAME = re.compile(r"[A-Za-z0-9_.-]+")
COMPOSE = re.compile(r"(?:docker-)?compose(?:[.-][\w.-]+)?\.ya?ml$")


def finding(rule, level, category, where, message):
    return dict(id=rule, severity=level, category=category, where=str(where), message=message)


# Restricted YAML reader. Values stay strings so ports and credentials are never
# converted to numbers or booleans. Unsupported input must not imply absence.
def split_flow(s, delimiter):
    start = depth = 0
    quote = None
    escaped = False
    for i, c in enumerate(s):
        if escaped:
            escaped = False
        elif quote:
            if c == quote:
                quote = None
            elif c == '\\' and quote == '"':
                escaped = True
        elif c in "'\"" and (not i or s[i-1] in " [{,:"):
            quote = c
        elif c == '#' and (not i or s[i-1].isspace()):
            s = s[:i]
            break
        elif c in '[{':
            depth += 1
        elif c in ']}':
            depth -= 1
        elif not depth and c == delimiter:
            yield s[start:i].strip()
            start = i+1
    if quote or depth:
        raise ValueError
    yield s[start:].strip()


def unquote(s):
    if s.startswith(("'", '"')):
        if len(s) < 2 or s[-1] != s[0]:
            raise ValueError
        return json.loads(s) if s[0] == '"' else s[1:-1].replace("''", "'")
    return s


def value(s):
    if s.startswith(('[', '{')):
        if s[-1] != {'[': ']', '{': '}'}[s[0]]:
            raise ValueError
        items = [x for x in split_flow(s[1:-1], ',') if x]
        if s[0] == '[':
            return [value(x) for x in items]
        result = {}
        for item in items:
            key, sep, v = item.partition(':')
            key = unquote(key.strip())
            if not sep or key in result:
                raise ValueError
            result[key] = value(v.strip())
        return result
    if s.startswith(('!', '|', '>')):
        raise ValueError
    return unquote(s)


PAIR = re.compile(r"""("[^"]+"|'[^']+'|[\w.<>-]+):(?:\s+(.*)|$)""")


def parse(text):
    rows = []
    scalar_indent = None
    for line in text.splitlines():
        indent = len(line)-len(line.lstrip())
        if scalar_indent is not None:
            if not line.strip() or indent > scalar_indent:
                continue
            scalar_indent = None
        if '\t' in line[:indent]:
            raise ValueError
        s = next(split_flow(line.strip(), None))
        if not s or (not rows and s == '---'):
            continue
        if s.startswith('- ') and PAIR.fullmatch(s[2:].strip()):
            # Expand "- target: 80" into a list marker and an indented map.
            rows.append((indent, '-'))
            indent += len(s)-len(s[1:].lstrip())
            s = s[1:].lstrip()
        # Ignore command bodies, which can contain YAML-looking fragments.
        if re.fullmatch(r'(?:command|entrypoint|test):\s*[>|][-+]?', s):
            scalar_indent = indent
            s = s.split(':')[0]+': multiline'
        rows.append((indent, s))

    def block(i, depth=0):
        if depth > 64:
            raise ValueError
        offset = rows[i][0]
        seq = rows[i][1].split(' ', 1)[0] == '-'
        result = [] if seq else {}
        while i < len(rows) and rows[i][0] == offset:
            s = rows[i][1]
            if seq:
                if s != '-' and not s.startswith('- '):
                    break
                v = s[1:].strip()
            else:
                match = PAIR.fullmatch(s)
                if not match:
                    raise ValueError
                key, v = match.groups()
                key, v = unquote(key), v or ''
                if key in result:
                    raise ValueError
            i += 1
            # Anchored definitions can still be inspected locally. References
            # are handled as incomplete rather than expanded.
            v = re.sub(r'^&[\w.-]+(?:\s+|$)', '', v)
            if not v and i < len(rows) and (rows[i][0] > offset or
                    (not seq and rows[i][0] == offset and rows[i][1].startswith('-'))):
                item, i = block(i, depth+1)
            else:
                item = value(v)
            if seq:
                result.append(item)
            else:
                result[key] = item
        return result, i

    if not rows:
        return {}
    result, end = block(0)
    if end != len(rows) or not isinstance(result, dict):
        raise ValueError
    return result


def literal(v):
    if not isinstance(v, str) or not v.strip() or v.lower() in ('null', '~'):
        return False
    # A literal default is still embedded in the file.
    if re.fullmatch(r'\$\w+|\$\{\w+(?::?[?+].*)?\}', v):
        return False
    return not re.fullmatch(r'\$\{\w+:?-(?:\$\w+|\$\{\w+\})?\}', v)



def environment(env):
    if isinstance(env, dict):
        return env
    if isinstance(env, list):
        return {v.partition('=')[0].strip(): v.partition('=')[2].strip()
                for v in env if isinstance(v, str)}
    return {}


def public_port(entry):
    if isinstance(entry, dict):
        host, port = entry.get('host_ip', ''), entry.get('published', '')
    elif isinstance(entry, str):
        parts = entry.rsplit(':', 2)
        if len(parts) < 2:
            return
        host, port = (parts[0] if len(parts) == 3 else ''), parts[-2]
    else:
        return
    if not isinstance(port, str) or not re.fullmatch(r'\d{1,5}(?:-\d{1,5})?', port) or port in ('80', '443'):
        return
    if host:
        try:
            if ipaddress.ip_address(str(host).strip('[]')).is_loopback:
                return
        except ValueError:
            return
    return port


def volume(entry, base):
    if isinstance(entry, dict):
        kind = entry.get('type', 'volume')
        source, target = entry.get('source', ''), entry.get('target', '')
    elif isinstance(entry, str):
        parts = re.sub(r'\$\{[^}]*\}', '$', entry).split(':')
        source, target = ('', entry) if len(parts) == 1 else parts[:2]
        kind = 'bind' if source.startswith(('.', '/')) else 'volume'
    else:
        return None, ''
    if not isinstance(source, str) or not isinstance(target, str):
        return None, ''
    if kind == 'tmpfs' or source.endswith('/docker.sock') or target.endswith('/docker.sock'):
        return '', target
    if source in ('/etc/localtime', '/etc/timezone', '/etc/hosts'):
        return '', target
    if not source or '$' in source or source.startswith(('~', '*')):
        return None, target
    return (os.path.abspath(base / source) if kind == 'bind' else 'volume:'+source), target


def unresolved(obj):
    if isinstance(obj, dict):
        return '<<' in obj or 'extends' in obj or any(map(unresolved, obj.values()))
    if isinstance(obj, list):
        return any(map(unresolved, obj))
    return isinstance(obj, str) and bool(re.fullmatch(r'\*[\w.-]+', obj))


def inspect_service(name, cfg, path, partial=False):
    out = []
    where = f'{path}:{name}'

    def add(rule, level, category, msg):
        out.append(finding(rule, level, category, where, msg))

    if not isinstance(cfg, dict):
        cfg, partial = {}, True
    image = cfg.get('image', '')
    mounts = cfg.get('volumes', [])
    ports = cfg.get('ports', [])
    if not isinstance(image, str) or not isinstance(mounts, list) or not isinstance(ports, list):
        partial = True
        image = image if isinstance(image, str) else ''
        mounts = mounts if isinstance(mounts, list) else []
        ports = ports if isinstance(ports, list) else []
    partial = partial or unresolved(cfg)
    if partial:
        add('compose.partial', 'info', 'compose', 'Inheritance or unsupported fields limit checks.')
    leaf = image.split('@')[0].split('/')[-1]
    if '$' in image:
        add('image.variable', 'info', 'update', 'Image reference depends on interpolation.')
    if image and '$' not in image and '@' not in image and not image.startswith('*'):
        if ':' not in leaf or leaf.endswith(':latest'):
            add('image.floating', 'high', 'update', 'Image uses latest or has no tag.')
        else:
            add('image.tag', 'low', 'update', 'Image tag can be reassigned.')
    sources = []
    for entry in mounts:
        source, target = volume(entry, path.parent)
        if target.endswith('/docker.sock') or (isinstance(entry, str) and
                entry.split(':')[0].endswith('/docker.sock')) or (isinstance(entry, dict)
                and str(entry.get('source', '')).endswith('/docker.sock')):
            add('security.socket', 'high', 'security', 'Docker socket mounted.')
        if source != '':
            sources.append(source)
    image_name = leaf.split(':')[0]
    stateful = (STATEFUL.search(image_name) or STATEFUL.fullmatch(name)) and not (
        image_name.endswith(('-exporter', '-backup', '-client')) or image_name == 'immich-machine-learning')
    if not partial:
        health = cfg.get('healthcheck', {})
        if stateful and not sources:
            add('data.no_volume', 'high', 'backup', 'Stateful service lacks a persistent mount.')
        if stateful and (not health or isinstance(health, dict) and (
                str(health.get('disable')).lower() == 'true' or health.get('test') in (['NONE'], 'NONE'))):
            add('health.missing', 'medium', 'update', 'No active healthcheck for stateful service.')
        if str(cfg.get('restart', '')).lower() in ('', 'no', 'false', 'null') and not (
                isinstance(cfg.get('deploy'), dict) and cfg['deploy'].get('restart_policy')):
            add('restart.missing', 'low', 'reliability', 'No restart policy.')
    if str(cfg.get('privileged')).lower() in ('true', 'yes', 'on'):
        add('security.privileged', 'high', 'security', 'Privileged container.')
    for entry in ports:
        port = public_port(entry)
        if port:
            add('security.port', 'low', 'security', f'Check exposure of host port {port}.')
    for key, v in environment(cfg.get('environment')).items():
        if SECRET.search(key) and literal(v) and not unresolved(v):
            add('security.secret', 'medium', 'security', 'Possible plaintext credential in environment.')
            break
    return out, sources, partial


def walk_local(root, excluded, onerror=None):
    # Prune known repository roots before os.walk can enumerate their contents.
    if any(Path(os.path.abspath(root)).is_relative_to(p) for p in excluded):
        return
    for base, dirs, names in os.walk(root, onerror=onerror):
        here = Path(os.path.abspath(base))
        dirs[:] = [d for d in dirs if here/d not in excluded]
        yield Path(base), dirs, names


def projects(roots, files, out, excluded=()):
    if files:
        return [files]
    found = set()

    def error(exc):
        out.append(finding('compose.unreadable', 'info', 'compose', exc.filename,
                           'Cannot scan this path.'))

    for root in roots:
        if root.is_dir():
            for base, dirs, names in walk_local(root, excluded, onerror=error):
                found.update(Path(base)/n for n in names if COMPOSE.fullmatch(n))
        else:
            found.add(root)
    groups = []
    for path in sorted(found):
        if '.override.' in path.name:
            continue
        group = [path]
        found.remove(path)
        if path.stem in ('compose', 'docker-compose'):
            for ext in ('.yaml', '.yml'):
                override = path.with_name(path.stem+'.override'+ext)
                if override in found:
                    group.append(override)
                    found.remove(override)
        groups.append(group)
    return groups + [[p] for p in sorted(found)]


def merge(base, extra, directory):
    if not isinstance(base, dict) or not isinstance(extra, dict):
        return extra
    result = {**base, **extra}
    for k in base.keys() & extra.keys():
        a, b = base[k], extra[k]
        if k == 'environment':
            result[k] = {**environment(a), **environment(b)}
        elif k == 'volumes' and isinstance(a, list) and isinstance(b, list):
            result[k] = list({volume(x, directory)[1]: x for x in a+b}.values())
        elif k == 'ports' and isinstance(a, list) and isinstance(b, list):
            result[k] = a + [p for p in b if p not in a]
        elif isinstance(a, dict) and isinstance(b, dict):
            result[k] = {**a, **b}
    return result


def read_config(path):
    if not stat.S_ISREG(path.lstat().st_mode):
        raise ValueError
    with path.open(encoding='utf-8-sig') as stream:
        data = stream.read(4_194_305)
    if len(data) > 4_194_304:
        raise ValueError
    return parse(data)


def compose(groups, out):
    inventory = {}
    incomplete = any(f['id'] == 'compose.unreadable' for f in out)
    for group in groups:
        services = {}
        partial = group[0].stem.endswith('.override') and len(group) == 1
        for path in group:
            try:
                doc = read_config(path)
                entries = doc.get('services')
                if not isinstance(entries, dict) or any(not NAME.fullmatch(n) for n in entries):
                    raise ValueError
                if 'include' in doc or '<<' in doc:
                    partial = True
                    out.append(finding('compose.partial', 'info', 'compose', path,
                                       'External includes or aliases were not expanded.'))
                for name, cfg in entries.items():
                    services[name] = merge(services.get(name, {}), cfg, group[0].parent)
            except (OSError, ValueError, RecursionError):
                partial = True
                out.append(finding('compose.unreadable', 'info', 'compose', path,
                                   'Unreadable or unsupported Compose file.'))
        incomplete |= partial
        for name, cfg in services.items():
            issues, sources, uncertain = inspect_service(name, cfg, group[0], partial)
            out.extend(issues)
            inventory.setdefault(name, []).append((sources, uncertain))
    return inventory, incomplete


def failed_units():
    # Avoid PATH overrides, pagers and remote D-Bus addresses from the environment.
    try:
        proc = subprocess.run(['/usr/bin/systemctl', '--failed', '--plain', '--no-legend', '--no-pager'],
                              env={'LC_ALL': 'C'}, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, timeout=5)
        if not proc.returncode:
            return bool(proc.stdout.strip())
    except (OSError, subprocess.TimeoutExpired):
        pass
    return None


def exposed(path):
    meta = path.lstat()
    if not (stat.S_ISREG(meta.st_mode) and meta.st_mode & 4):
        return False
    with path.open(errors='ignore') as stream:
        head = stream.read(4000)
    pattern = r"""(?:^|[\s{,])["']?([\w.-]+)["']?\s*[:=]\s*("[^"]*"|'[^']*'|[^\s,}#]+)"""
    for key, v in re.findall(pattern, head):
        v = v.strip("\"'")
        if SECRET.search(key) and len(v) >= 6 and not v.startswith('$') and literal(v):
            return True
    return False


TOOLS = ('restic', 'kopia', 'borg', 'rclone')


def host(out, etc=Path('/etc'), excluded=()):
    failed = failed_units()
    if failed:
        out.append(finding('host.failed', 'medium', 'reliability', 'host', 'Failed systemd units present.'))
    elif failed is None:
        out.append(finding('host.systemd_unknown', 'info', 'host', 'host', 'Cannot inspect systemd.'))
    tools = [t for t in TOOLS if shutil.which(t)]
    if tools:
        out.append(finding('backup.tools', 'info', 'backup', 'host', 'On PATH: '+', '.join(tools)))
    else:
        out.append(finding('backup.no_tools', 'info', 'backup', 'host', 'No known backup tool on PATH.'))
    if not shutil.which('docker'):
        out.append(finding('host.no_docker', 'info', 'host', 'host', 'Docker CLI absent from PATH.'))
    try:
        disk = shutil.disk_usage('/')
        pct = 100*disk.used/(disk.used+disk.free)
        if pct >= 70:
            out.append(finding('host.disk', 'high' if pct >= 85 else 'medium',
                               'reliability', '/', f'Root disk {pct:.1f}% full.'))
    except (OSError, ZeroDivisionError):
        out.append(finding('host.disk_unknown', 'info', 'host', '/', 'Disk usage unavailable.'))
    for base, dirs, files in walk_local(etc, excluded):
        if Path(base) == etc:
            dirs[:] = sorted(set(dirs)-{'fail2ban', 'iscsi', 'security'})
        for name in sorted(files):
            path = Path(base)/name
            if path.suffix in ('.json', '.yaml', '.yml', '.toml', '.conf'):
                try:
                    if exposed(path):
                        out.append(finding('security.readable', 'medium', 'security', path,
                                           'World-readable config may contain a credential.'))
                except OSError:
                    continue


ENGINES = TOOLS[:3]
DAY = 86400


def local_path(s):
    return (isinstance(s, str) and s.startswith('/') and not s.startswith('//')
            and not any(c in s for c in '\0\r\n$?#'))


def defaults():
    repos = []
    for engine in ENGINES:
        env_name = {'restic': 'RESTIC_REPOSITORY', 'kopia': 'KOPIA_REPOSITORY',
                    'borg': 'BORG_REPO'}[engine]
        paths = [os.getenv(env_name, '')] + [base+'/'+engine for base in
                                           ('/var/backups', '/backup', '/backups', '/mnt/backup', '/srv/backup')]
        repos.extend(dict(tool=engine, path=p) for p in dict.fromkeys(paths) if local_path(p))
    return repos


def freshness(out, where, stamp, now, label):
    age = now - stamp
    if age < 0:
        out.append(finding('backup.future', 'info', 'backup', where, 'Timestamp is in the future.'))
        return
    level = 'high' if age > 30*DAY else 'medium' if age > 7*DAY else 'info'
    out.append(finding('backup.age', level, 'backup', where,
                       f'{label} modified {age/DAY:.2f} days ago.'))


def probe(repos, out, now):
    """Only stat known paths. Directory updates can also reflect prune operations."""
    checked, states = [], []
    for repo in repos or defaults():
        tool, root = repo['tool'], Path(repo['path'])
        where = f'{tool} {root}'
        checked.append(str(root))
        status = 'unknown'
        try:
            meta = root.stat()
        except (FileNotFoundError, NotADirectoryError):
            status = 'missing'
            if repos:
                out.append(finding('backup.missing', 'high', 'backup', where,
                                   'Expected local repository path is absent.'))
        except OSError:
            out.append(finding('backup.unknown', 'info', 'backup', where, 'Cannot stat repository.'))
        else:
            try:
                if not stat.S_ISDIR(meta.st_mode):
                    raise ValueError
                if tool == 'restic':
                    stamp = (root/'snapshots').stat()
                    if not stat.S_ISDIR(stamp.st_mode):
                        raise ValueError
                    label = 'Snapshot directory (proxy)'
                else:
                    signature = 'config' if tool == 'borg' else 'kopia.repository'
                    if not stat.S_ISREG((root/signature).stat().st_mode):
                        raise ValueError
                    if tool == 'borg' and not stat.S_ISDIR((root/'data').stat().st_mode):
                        raise ValueError
                    # Repository roots can be unchanged across many snapshots.
                    # Never turn their mtime into a stale-snapshot alarm.
                    stamp = meta
                    label = 'Repository root (snapshot age unknown)'
                if 'marker' in repo:
                    try:
                        stamp = Path(repo['marker']).stat()
                    except (FileNotFoundError, NotADirectoryError):
                        out.append(finding('backup.marker_missing', 'high', 'backup', where,
                                           'Expected success marker is absent.'))
                        states.append('unknown')
                        continue
                    if not (stat.S_ISREG(stamp.st_mode) or stat.S_ISDIR(stamp.st_mode)):
                        raise ValueError
                    label = 'User-specified snapshot marker'
                status = 'seen'
                if tool != 'restic' and 'marker' not in repo:
                    out.append(finding('backup.activity', 'info', 'backup', where,
                                       f'{label} modified {(now-stamp.st_mtime)/DAY:.2f} days ago.'))
                else:
                    freshness(out, where, stamp.st_mtime, now, label)
            except (OSError, ValueError):
                out.append(finding('backup.unknown', 'info', 'backup', where,
                                   'Repository layout or snapshot marker unavailable.'))
        states.append(status)
    if not repos and 'seen' not in states:
        out.append(finding('backup.not_found', 'info', 'backup', 'host',
                           'No recognizable repository. Checked '+', '.join(checked)))
    return states


def expectations(path):
    doc = read_config(path)
    if not doc or unresolved(doc) or doc.keys()-{'services', 'directories', 'repositories'}:
        raise ValueError
    for key in ('services', 'directories', 'repositories'):
        if not isinstance(doc.get(key, []), list):
            raise ValueError
    if any(not isinstance(s, str) or not NAME.fullmatch(s) for s in doc.get('services', [])):
        raise ValueError
    if not all(map(local_path, doc.get('directories', []))):
        raise ValueError
    for repo in doc.get('repositories', []):
        if (not isinstance(repo, dict) or repo.keys()-{'tool', 'path', 'marker', 'sources'}
                or repo.get('tool') not in ENGINES or not local_path(repo.get('path'))
                or ('marker' in repo and not local_path(repo['marker']))):
            raise ValueError
        sources = repo.get('sources', [])
        if not isinstance(sources, list) or any(not isinstance(s, str) or not (
                local_path(s) or re.fullmatch(r'volume:[\w.-]+', s)) for s in sources):
            raise ValueError
    return doc


def covers(parent, child):
    if parent.startswith('volume:') or child.startswith('volume:'):
        return parent == child
    return Path(os.path.normpath(child)).is_relative_to(os.path.normpath(parent))


def compare(doc, inventory, incomplete, states, out):
    repos = doc.get('repositories', [])
    mounts = [s for entries in inventory.values() for sources, _ in entries for s in sources if s]

    def check(source, where):
        # Only a complete, explicit source inventory can prove a configuration gap.
        matched = [state for repo, state in zip(repos, states)
                   if any(covers(p, source) for p in repo.get('sources', []))]
        if 'seen' in matched:
            rule, level, msg = 'mapped', 'info', 'Declared source maps to a detected repository. Contents unverified.'
        elif matched and all(s == 'missing' for s in matched):
            rule, level, msg = 'unavailable', 'high', 'All repositories declared for this source are absent.'
        elif not matched and repos and all('sources' in r for r in repos):
            rule, level, msg = 'uncovered', 'high', 'Source absent from the declared backup jobs.'
        else:
            rule, level, msg = 'unknown', 'info', 'Cannot establish source coverage from repository metadata.'
        out.append(finding('expect.'+rule, level, 'backup', where, msg))

    for name in dict.fromkeys(doc.get('services', [])):
        entries = inventory.get(name, [])
        if len(entries) != 1 or entries[0][1]:
            if not entries and not incomplete:
                out.append(finding('expect.service', 'high', 'backup', name, 'Expected service absent from scan.'))
            else:
                out.append(finding('expect.ambiguous', 'info', 'backup', name, 'Service missing from partial scan or ambiguous.'))
            continue
        sources = entries[0][0]
        if not sources:
            out.append(finding('expect.volume', 'high', 'backup', name, 'Expected service has no persistent mount.'))
        for index, source in enumerate(sources, 1):
            where = f'{name} mount #{index}'
            if source:
                check(source, where)
            else:
                out.append(finding('expect.unknown', 'info', 'backup', where, 'Anonymous or variable mount.'))
    for path in dict.fromkeys(doc.get('directories', [])):
        try:
            if not stat.S_ISDIR(Path(path).stat().st_mode):
                raise NotADirectoryError
        except (FileNotFoundError, NotADirectoryError):
            out.append(finding('expect.directory', 'high', 'backup', path, 'Expected local directory absent.'))
            continue
        except OSError:
            out.append(finding('expect.unknown', 'info', 'backup', path, 'Cannot stat expected directory.'))
            continue
        if not any(covers(s, path) or covers(path, s) for s in mounts):
            out.append(finding('expect.unmounted', 'info', 'backup', path, 'No overlapping Compose bind mount.'))
        check(path, path)


ADVICE = {
    'image.floating': 'Check release notes and pin a tested image version or digest.',
    'image.tag': 'Record the tested image digest in Compose.',
    'data.no_volume': 'Locate the data directory and plan a persistent mount before recreating.',
    'security.socket': 'Review Docker API needs and remove unnecessary socket mounts.',
    'security.privileged': 'Identify required capabilities and drop privileged mode where possible.',
    'security.secret': 'Move credentials to secrets or a protected env_file and rotate exposed values.',
    'security.readable': 'Review ownership and restrict config permissions.',
    'security.port': 'Review firewall rules and bind local-only services to loopback.',
    'health.missing': 'Define a readiness probe and test it during startup.',
    'restart.missing': 'Choose a restart policy for services meant to stay online.',
    'host.disk': 'Check disk usage and reserve space before updating.',
    'host.failed': 'Inspect systemctl --failed and the affected unit logs.',
    'backup.age': 'Check the last successful snapshot and test a restore in isolation.',
    'backup.marker_missing': 'Check the success marker path and recent backup job logs.',
    'backup.missing': 'Verify the repository path and backup disk mount.',
    'expect.uncovered': 'Compare the source with your backup job include and exclude lists.',
    'expect.service': 'Check the service name and the Compose files selected for this scan.',
    'expect.directory': 'Verify the expected path and disk mount on this host.',
    'expect.volume': 'Identify where this service stores persistent data.',
    'compose.unreadable': 'Review the file syntax and permissions before relying on this scan.',
    'compose.partial': 'Review inherited service settings in the resolved Compose configuration.',
}


def render(files, out, machine):
    findings = sorted(out, key=lambda f: LEVELS.index(f['severity']))
    if machine:
        return json.dumps(dict(schema_version=1, generated_at=int(time.time()),
                               compose_files=list(map(str, files)), findings=findings), indent=2)
    lines = [f'selfhost-audit (read-only) — {len(files)} compose file(s) selected', '']
    advice = {}
    for f in findings:
        loc = ''.join(c if c.isprintable() else '?' for c in f['where'])
        lines.append(f"[{f['severity'].upper():6}] {f['id']}  {f['message']}  ({loc})")
        if f['severity'] != 'info' or f['id'].startswith('compose.'):
            tip = ADVICE.get(f['id'], 'Review backup job logs and verify the expected sources.')
            advice.setdefault(tip, loc)
    lines.append('\nSummary: '+', '.join(f"{sum(f['severity']==level for f in findings)} {level}"
                                          for level in LEVELS))
    lines.append('\nNext steps / 下一步建议')
    if not advice:
        advice['Test a restore in isolation. This scan cannot verify recoverability.'] = 'backup'
    lines.extend(f'- {loc}: {tip}' for tip, loc in list(advice.items())[:3])
    return '\n'.join(lines)


def main(argv=None):
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    cli.add_argument('paths', type=Path, nargs='*', help='files or recursive scan roots')
    cli.add_argument('-f', '--file', type=Path, action='append', help='merge one project in order')
    cli.add_argument('--no-host', action='store_true', help='skip host and automatic repository probes')
    cli.add_argument('--expectations', type=Path, help='explicit expectations YAML')
    cli.add_argument('--output', type=Path, help='new report file (never overwrite)')
    cli.add_argument('--json', action='store_true')
    args = cli.parse_args(argv)
    if args.paths and args.file:
        cli.error('paths and -f/--file are mutually exclusive')
    roots = args.paths or [Path('.')]
    out = []
    base = args.file[0].parent if args.file else roots[0] if roots[0].is_dir() else roots[0].parent
    config = args.expectations or base/'audit-expectations.yaml'
    doc = {}
    invalid = False
    try:
        doc = expectations(config)
    except FileNotFoundError:
        invalid = bool(args.expectations)
    except (ValueError, OSError, RecursionError):
        invalid = True
    if invalid:
        out.append(finding('expect.invalid', 'info', 'backup', config,
                           'Invalid or unreadable expectations. Coverage checks skipped.'))
    repos = doc.get('repositories', [])
    excluded = {Path(os.path.abspath(r['path'])) for r in repos or defaults()}
    groups = projects(roots, args.file, out, excluded)
    inventory, incomplete = compose(groups, out)
    if not args.no_host:
        host(out, excluded=excluded)
    states = probe(repos, out, time.time()) if repos or not args.no_host else []
    compare(doc, inventory, incomplete, states, out)
    report = render([p for group in groups for p in group], out, args.json)
    if args.output:
        try:
            with open(args.output, 'x', encoding='utf-8',
                      opener=lambda p, flags: os.open(p, flags, 0o600)) as stream:
                print(report, file=stream)
        except OSError:
            cli.error('cannot create report (choose a new writable path)')
    else:
        print(report)
    return 2 if invalid or any(f['id']=='compose.unreadable' for f in out) else 0


if __name__ == '__main__':
    sys.exit(main())
