import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from types import SimpleNamespace

import audit as a


def ids(out):
    return [f['id'] for f in out]


class Checks(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.path = self.root/'compose.yaml'
        self.out = []

    def scan(self, text):
        self.path.write_text(text)
        return a.compose(a.projects([self.root], [], self.out), self.out)

    def test_stack(self):
        self.scan("""services:
    immich:
        image: ghcr.io/immich-app/immich-server:latest
        volumes: [./photos:/data]
        ports:
          - "2283:2283" # public
        environment:
          OTHER: ${REF}
          DB_PASSWORD: "hidden # value"
    watchtower:
        image: containrrr/watchtower
        privileged: true
        volumes:
          - type: bind
            source: /var/run/docker.sock
            target: /socket
    db:
        image: registry:5000/postgres:16
        environment:
          - POSTGRES_PASSWORD=hidden
        ports:
          - target: 5432
            published: "5432"
            protocol: tcp
volumes:
    postgres:
""")
        self.assertCountEqual(ids(self.out), ['image.floating']*2 + ['image.tag'] +
                              ['security.socket', 'security.privileged', 'data.no_volume'] +
                              ['restart.missing']*3 + ['security.secret', 'security.port', 'health.missing']*2)
        self.assertNotIn('hidden', str(self.out))

    def test_clean(self):
        self.scan("""services:
  db:
    image: postgres@sha256:"""+'a'*64+"""
    healthcheck: {test: [CMD, pg_isready]}
    volumes: [data:/data]
    env_file: .env
    environment: {TOKEN: ${SECRET}, PASSWORD_FILE: /secret}
    privileged: false
    ports:
    - 127.0.0.1:5000:80
    - "[::1]:5432:5432"
    - 443:443
    - target: 80
      host_ip: 127.0.0.2
      published: 9999
    restart: always
""")
        self.assertEqual(self.out, [])

    def test_override(self):
        (self.root/'compose.override.yml').write_text("""services:
  db:
    volumes: [./db:/data]
    environment: [PASSWORD=${PASS}]
    healthcheck: {test: [CMD, ping]}
""")
        data, _ = self.scan("""services:
  db:
    image: postgres:16
    environment: {PASSWORD: hidden}
    restart: always
""")
        self.assertEqual(ids(self.out), ['image.tag'])
        self.assertEqual(data['db'], [([str(self.root/'db')], False)])

    def test_inheritance(self):
        self.scan("""x-base: &base
  volumes: [db:/data]
services:
  db:
    <<: *base
    image: postgres:16
  other:
    extends: db
""")
        self.assertCountEqual(ids(self.out), ['compose.partial']*2+['image.tag'])

    def test_disabled(self):
        self.scan("""services:
  db:
    image: postgres:15
    healthcheck: {disable: true}
    volumes: []
    restart: "no"
    environment: [TOKEN=${TOKEN:-hidden}]
""")
        self.assertIn('health.missing', ids(self.out))
        self.assertIn('security.secret', ids(self.out))
        self.assertIn('data.no_volume', ids(self.out))
        self.assertIn('restart.missing', ids(self.out))

    def test_parse_error(self):
        self.scan('services: [hidden')
        self.assertEqual(ids(self.out), ['compose.unreadable'])
        self.assertNotIn('hidden', str(self.out))

    def test_host(self):
        cfg = self.root/'app.json'
        cfg.write_text('{"password": "hidden123"}')
        for percent, failed, mode in [(85, True, 0o644), (70, False, 0o600), (69, None, 0o644)]:
            cfg.chmod(mode)
            if percent == 69:
                cfg.write_text('token = ${VARIABLE}')
            out = []
            with patch.object(a, 'failed_units', return_value=failed), \
                    patch('shutil.which', return_value=None if failed else '/bin/tool'), \
                    patch('shutil.disk_usage', return_value=SimpleNamespace(used=percent, free=100-percent)):
                a.host(out, self.root)
            self.assertEqual('host.failed' in ids(out), bool(failed))
            self.assertEqual('host.systemd_unknown' in ids(out), failed is None)
            self.assertEqual('security.readable' in ids(out), percent == 85)
            self.assertEqual('backup.no_tools' in ids(out), bool(failed))
            self.assertEqual('host.no_docker' in ids(out), bool(failed))
            self.assertEqual([f['severity'] for f in out if f['id']=='host.disk'],
                             {85:['high'], 70:['medium'], 69:[]}[percent])
            self.assertNotIn('hidden', str(out))

    def test_ages(self):
        now = 100*a.DAY
        for tool in a.ENGINES:
            root = self.root/tool
            root.mkdir()
            marker = root/'snapshots'
            marker.mkdir()
            repo = dict(tool=tool, path=str(root))
            if tool != 'restic':
                repo['marker'] = str(marker)
                (root/('config' if tool == 'borg' else 'kopia.repository')).touch()
                if tool == 'borg':
                    (root/'data').mkdir()
            for age, level in [(0,'info'), (7*a.DAY,'info'), (7*a.DAY+1,'medium'),
                               (30*a.DAY,'medium'), (30*a.DAY+1,'high'), (-1,'info')]:
                out = []
                os.utime(marker, (now-age, now-age))
                with patch('builtins.open', side_effect=AssertionError), \
                        patch.object(Path, 'open', side_effect=AssertionError), \
                        patch('os.scandir', side_effect=AssertionError):
                    self.assertEqual(a.probe([repo], out, now), ['seen'])
                self.assertEqual(out[0]['severity'], level)
                self.assertEqual(ids(out), ['backup.age' if age >= 0 else 'backup.future'])

    def test_repository_signatures(self):
        for tool, signature in [('borg', 'config'), ('kopia', 'kopia.repository')]:
            repo = dict(tool=tool, path=str(self.root))
            out = []
            self.assertEqual(a.probe([repo], out, 0), ['unknown'])
            (self.root/signature).touch()
            if tool == 'borg':
                (self.root/'data').mkdir()
            self.assertEqual(a.probe([repo], out, 2000000000), ['seen'])
            self.assertEqual(ids(out), ['backup.unknown', 'backup.activity'])
            self.assertTrue(all(f['severity']=='info' for f in out))

    def test_missing_repo(self):
        repo = dict(tool='restic', path=str(self.root/'missing'))
        with patch.object(a, 'defaults', return_value=[repo]):
            a.probe([], self.out, 0)
        self.assertIn(repo['path'], str(self.out))
        self.assertEqual(ids(self.out), ['backup.not_found'])
        self.assertEqual(self.out[0]['severity'], 'info')
        self.assertEqual(a.probe([repo], self.out, 0), ['missing'])
        self.assertEqual(self.out[-1]['severity'], 'high')
        with patch.object(Path, 'stat', side_effect=PermissionError):
            self.assertEqual(a.probe([repo], self.out, 0), ['unknown'])
        self.assertEqual(self.out[-1]['severity'], 'info')

    def test_expectations(self):
        inv, partial = self.scan("""services:
  app:
    volumes: [./photos:/data, db:/db]
  worker:
    image: worker:1
""")
        folder = self.root/'photos'
        folder.mkdir()
        cfg = self.root/'audit-expectations.yaml'
        cfg.write_text(f"""services: [app, worker, missing]
directories:
  - {folder}
  - {self.root}/absent
repositories:
  - tool: restic
    path: {self.root}
    sources: [{folder}, volume:db]
""")
        doc = a.expectations(cfg)
        out = []
        a.compare(doc, inv, partial, ['seen'], out)
        self.assertCountEqual(ids(out), ['expect.mapped']*3+['expect.volume', 'expect.service', 'expect.directory'])
        self.assertTrue(all(f['severity']=='high' for f in out if f['id']!='expect.mapped'))
        doc['services'] = ['app']
        doc['directories'] = []
        doc['repositories'][0]['sources'] = [str(self.root/'photo'), 'volume:db2']
        out = []
        a.compare(doc, inv, False, ['seen'], out)
        self.assertEqual(ids(out), ['expect.uncovered']*2)
        doc['repositories'][0]['sources'] = [str(self.root), 'volume:db']
        out = []
        a.compare(doc, inv, False, ['missing'], out)
        self.assertEqual(ids(out), ['expect.unavailable']*2)
        out = []
        a.compare(doc, inv, False, ['unknown'], out)
        self.assertEqual(ids(out), ['expect.unknown']*2)

    def test_ambiguous(self):
        inv = {'db': [([],False), ([],False)]}
        doc = dict(services=['db','absent'], directories=[str(self.root)])
        a.compare(doc, inv, True, [], self.out)
        self.assertCountEqual(ids(self.out), ['expect.ambiguous']*2+['expect.unmounted','expect.unknown'])
        self.assertTrue(all(f['severity']=='info' for f in self.out))

    def test_cli(self):
        import contextlib
        import io
        self.path.write_text("""services:
  app:
    image: app
    privileged: true
    environment: [PASSWORD=hidden]
    ports: ["8080:80"]
""")
        (self.root/'audit-expectations.yaml').write_text('services: [app]')
        before = list(self.root.iterdir())
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), patch('socket.socket', side_effect=AssertionError):
            self.assertEqual(a.main(['--no-host', str(self.root)]), 0)
        self.assertEqual(before, list(self.root.iterdir()))
        report = buf.getvalue()
        self.assertNotIn('hidden', report)
        self.assertEqual(report.count('\n- '), 3)
        self.assertIn('下一步建议', report)
        self.assertNotIn('restart policy', report.split('下一步建议')[1])
        output = self.root/'out.json'
        args = ['--no-host','--json','-f',str(self.path),'--output',str(output)]
        self.assertEqual(a.main(args), 0)
        obj = json.loads(output.read_text())
        self.assertEqual(obj['schema_version'], 1)
        self.assertIn('expect.volume', ids(obj['findings']))
        self.assertNotIn('hidden', str(obj))
        self.assertEqual(output.stat().st_mode & 0o077, 0)
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
            a.main(args)
        self.assertEqual(json.loads(output.read_text()), obj)

    def test_invalid_manifest(self):
        import contextlib
        import io
        (self.root/'audit-expectations.yaml').write_text('repositories: [{tool: borg, path: https://hidden}]')
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(a.main(['--no-host', str(self.root)]), 2)
        self.assertIn('expect.invalid', buf.getvalue())
        self.assertNotIn('hidden', buf.getvalue())

    def test_variable_and_multiline(self):
        inv, _ = self.scan("""services:
  app:
    image: repo:${VERSION:-latest}
    command: >-
      echo "privileged: true"
      password: hidden
    volumes:
      - ${DIR:-/data}:/data
      - /etc/localtime:/etc/localtime:ro
    environment:
      - PASSWORD=${PASS:?required}
    restart: always
""")
        self.assertEqual(ids(self.out), ['image.variable'])
        self.assertEqual(inv, {'app': [([None], False)]})

    def test_repo_pruned(self):
        repo = self.root/'repo'
        repo.mkdir()
        (repo/'compose.yaml').write_text('invalid')
        self.path.write_text('services: {}')
        real = os.scandir
        def guarded(path):
            self.assertNotEqual(Path(path), repo)
            return real(path)
        with patch('os.scandir', guarded):
            groups = a.projects([self.root], [], self.out, {repo})
        self.assertEqual(groups, [[self.path]])

    def test_multi_project(self):
        (self.root/'docker-compose.yml').write_text('services: {db: {image: postgres:16}}')
        inv, partial = self.scan('services: {db: {image: postgres:17}}')
        self.assertEqual(len(inv['db']), 2)
        self.assertFalse(partial)
        self.assertEqual(ids(self.out).count('data.no_volume'), 2)

    def test_exposure_exceptions(self):
        for port in ['80:80', '127.0.0.1:8080:80', '8080', '${PORT}:80', {'target': '5000'}]:
            self.assertIsNone(a.public_port(port))
        for port in ['8080:80/tcp', '0.0.0.0:8080:80', '[::]:8080:80', {'published':'8080'}]:
            self.assertEqual(a.public_port(port), '8080')

    def test_no_remote(self):
        with patch.dict(os.environ, {'RESTIC_REPOSITORY':'s3:https://hidden',
                                     'BORG_REPO':'user@host:/secret',
                                     'KOPIA_REPOSITORY':'/local'}):
            paths = [r['path'] for r in a.defaults()]
        self.assertIn('/local', paths)
        self.assertNotIn('hidden', str(paths))
        self.assertNotIn('secret', str(paths))

    def test_missing_marker(self):
        (self.root/'snapshots').mkdir()
        marker = self.root/'success'
        repo = dict(tool='restic', path=str(self.root), marker=str(marker))
        self.assertEqual(a.probe([repo], self.out, 0), ['unknown'])
        self.assertEqual(ids(self.out), ['backup.marker_missing'])
        marker.touch()
        self.assertEqual(a.probe([repo], [], 0), ['seen'])

    def test_standalone_override(self):
        extra = self.root/'compose.override.yaml'
        extra.write_text('services: {db: {image: postgres:16}}')
        a.compose(a.projects([self.root], [], self.out), self.out)
        self.assertCountEqual(ids(self.out), ['image.tag', 'compose.partial'])

    def test_cli_coverage(self):
        import contextlib
        import io
        repo = self.root/'repo'
        (repo/'snapshots').mkdir(parents=True)
        self.path.write_text("""services:
  app:
    image: registry:5000/app:1
    volumes: [./data:/data, cache:/cache]
    restart: always
""")
        (self.root/'data').mkdir()
        (self.root/'audit-expectations.yaml').write_text(f"""services: [app]
directories: [{self.root}/data]
repositories:
  - tool: restic
    path: {repo}
    sources: [{self.root}/data]
""")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(a.main(['--no-host', '--json', str(self.root)]), 0)
        issues = json.loads(buf.getvalue())['findings']
        self.assertEqual(issues[0]['id'], 'expect.uncovered')
        self.assertEqual(issues[0]['where'], 'app mount #2')
        self.assertEqual(ids(issues).count('expect.mapped'), 2)

    def test_failed_units(self):
        for code, output, result in [(0,b'',False),(0,b'failed hidden',True),(1,b'bad',None)]:
            with patch('subprocess.run', return_value=SimpleNamespace(returncode=code, stdout=output)):
                self.assertIs(a.failed_units(), result)
        with patch('subprocess.run', side_effect=FileNotFoundError):
            self.assertIsNone(a.failed_units())

    def test_unknown_disk(self):
        with patch.object(a, 'failed_units', return_value=False), patch('shutil.disk_usage', side_effect=OSError):
            a.host(self.out, self.root)
        self.assertIn('host.disk_unknown', ids(self.out))
        self.assertNotIn('host.disk', ids(self.out))
