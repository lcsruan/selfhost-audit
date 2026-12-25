# selfhost-audit

[![tests](https://github.com/lcsruan/selfhost-audit/actions/workflows/test.yml/badge.svg)](https://github.com/lcsruan/selfhost-audit/actions/workflows/test.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

**Your backup job says success. Does it actually cover everything?**

selfhost-audit is a read-only CLI that checks your Docker Compose stacks and host for the failures that only show up when it's too late: floating `latest` images that break on update, docker.sock mounts, plaintext secrets, stateful services with no healthcheck, and gaps between what you *expect* to back up and what your backup jobs actually cover.

Zero dependencies. No network. No writes. One Python file.

## Quick start (30 seconds)

```sh
git clone https://github.com/lcsruan/selfhost-audit
cd selfhost-audit
python3 audit.py .
```

That's it. Python 3.10+, no installation, no Docker daemon access, no root.

```sh
python3 audit.py --no-host ./stack        # laptop checkout, skip host checks
python3 audit.py /opt/stacks --json       # machine-readable report
python3 audit.py . --expectations production.yaml
```

### Example output

```text
selfhost-audit (read-only) — 1 compose file(s) selected

[HIGH  ] image.floating  Image uses latest or has no tag.  (compose.yaml:db)
[MEDIUM] health.missing  No active healthcheck for stateful service.  (compose.yaml:db)
[MEDIUM] security.secret  Possible plaintext credential in environment.  (compose.yaml:db)

Summary: 1 high, 2 medium, 0 low, 0 info

Next steps / 下一步建议
- compose.yaml:db: Check release notes and pin a tested image version or digest.
- compose.yaml:db: Define a readiness probe and test it during startup.
- compose.yaml:db: Move credentials to secrets or a protected env_file and rotate exposed values.
```

## Why

Built after auditing my own VPS and finding no backup tool, no schedule, and no restore test — on a machine I thought was fine. Existing tools check containers *or* backups; this checks the gap between what you declared you care about and what is actually covered, and it never modifies anything.

## Checks

| Area | Evidence | Severity |
| --- | --- | --- |
| Images | Untagged or latest / mutable tag / interpolated image | high / low / info |
| Stateful services | No persistent mount / missing or disabled healthcheck | high / medium |
| Privileges | Docker socket mount or privileged container | high |
| Networking | Published non-loopback host ports except 80 and 443 | low |
| Credentials | Literal environment values with sensitive names, world-readable configs with possible secrets | medium |
| Reliability | Missing restart policy / failed systemd units | low / medium |
| Disk | Root filesystem at least 70% / 85% full | medium / high |
| Tool discovery | Docker, restic, Kopia, Borg and rclone on PATH | info |
| Backups | Snapshot directory or success marker older than 7 / 30 days | medium / high |
| Expectations | Missing service, persistent mount, directory, repository, marker or source in a complete inventory | high |
| Uncertainty | Unknown coverage, ambiguous service names, unsupported YAML, inaccessible metadata | info |

A finding is a reason to investigate. A clean report cannot demonstrate that a database backup is consistent or that a restore works.

## Compare expectations with backup jobs

Put `audit-expectations.yaml` in the first scan root, or beside the first file if scanning files. Use `--expectations FILE` to select another manifest. One manifest applies to the whole invocation. All three lists are optional.

```yaml
services: [immich, db]
directories:
  - /srv/photos
repositories:
  - tool: restic
    path: /mnt/backup/restic
    sources:
      - /srv/photos
      - volume:pgdata
  - tool: borg
    path: /mnt/offsite/borg
    marker: /var/lib/backup-jobs/borg.last-success
    sources: [/srv/photos]
```

- **Desired coverage** comes from `services` and `directories`. Use Compose service names, such as `db`, and absolute host directories. Directories can be independent of Compose. A directory without an overlapping bind mount gets an informational note.
- **Configured coverage** comes from `repositories[].sources`. Copy these from your backup job configuration. A service expands into its mounts in declaration order. A bind such as `./photos:/data` resolves relative to the first Compose file. A mount such as `pgdata:/var/lib/postgresql/data` matches `volume:pgdata` by its exact Compose key. Only list a volume if the job actually saves it. Backing up a live database directory may require a database-specific consistency procedure.
- A directory covers descendants by path components. `/srv/photo` does not cover `/srv/photos`. Symlinks, exclusions, container paths, database dumps and custom volume drivers are not resolved. Include all relevant mounts when declaring a service, or select individual directories instead.
- If every repository lists its sources, a missing source is **high**. For example, removing `volume:pgdata` above leaves the database mount uncovered even when both repositories were just updated. Omit `sources` if unknown. An empty list means the job covers nothing.
- A missing **declared** path or service is high. Permission errors, aliases, variable or anonymous mounts, duplicate service names and incomplete scans can leave coverage unknown. A mapped source only confirms agreement between declarations and detected repository metadata. The tool cannot inspect encrypted snapshot contents.

### What the timestamps mean

Explicit repositories replace discovery. Otherwise the tool checks absolute local paths in `RESTIC_REPOSITORY`, `KOPIA_REPOSITORY` and `BORG_REPO`, then each tool name beneath `/var/backups`, `/backup`, `/backups`, `/mnt/backup` and `/srv/backup`. Remote URLs are ignored. If none are recognized, the report lists attempted paths at info level.

| Engine | Local metadata checked | Age used for alerts |
| --- | --- | --- |
| restic | `snapshots/` | Directory mtime as an estimate. Pruning can refresh it. |
| Kopia | `kopia.repository` | Existing success marker if supplied |
| Borg | `config` and `data/` | Existing success marker if supplied |

For any tool, `marker` selects an existing absolute file or directory whose mtime the backup job updates on success. The auditor never creates or touches it. Use one marker per job. Borg and Kopia root mtimes alone are informational because snapshots can change without updating the root. Future timestamps are informational. Exactly 7 days stays info and exactly 30 days stays medium. Age measures elapsed 24-hour periods.

## Read-only promise

Only `--output PATH` creates a report. It requires a new file in an existing directory and requests mode 0600 on POSIX. Existing files and symlinks are never overwritten. Otherwise output goes to stdout. No updates, restarts, repairs, repository locks, restore commands, registry requests or telemetry.

The host check queries local systemd using `/usr/bin/systemctl --failed`. It inspects the first 4,000 characters of readable, world-readable regular JSON, YAML, TOML and conf files under `/etc`, skipping fail2ban, iscsi and security subtrees. Repository probes use only stat metadata. Use local scan roots and local filesystems to avoid OS-level access to network or automounted storage.

Environment values, systemd output and config contents are omitted. Reports still contain paths, service names and port numbers. Review them before sharing. Keep secrets out of names and paths.

## FAQ

**Why no PyYAML?** A single standard-library file works on a minimal host. The reader handles common indented mappings and lists, simple inline collections, quoted scalars, both environment forms and short/long ports and mounts. It skips multiline command bodies. It does not expand anchors, extends, includes or variables. Unsupported input may limit checks or skip a file. Files over 4,194,304 characters, symlink files, duplicate keys and unsupported YAML tags are rejected.

**Will it change my configuration?** No. Suggestions are printed only. It never opens files named by `env_file` for environment expansion or runs any command taken from Compose.

**How are projects grouped?** Directory scans recognize `compose` and `docker-compose` YAML files including dot and dash variants. A conventional base and its same-prefix `.override` are grouped. Other files are separate projects. Use repeated `-f` for ordered layers of one project. Later scalar settings win, environments merge by key, ports accumulate and mounts merge by target. This is a subset of Compose semantics. Findings on merged services identify the base project file.

**What can I automate?** JSON has integer `schema_version` 1, Unix `generated_at`, `compose_files` and `findings`. Each finding includes a stable rule `id`, `severity`, `category`, `where` and `message`. IDs can repeat. Match by ID and location. Exit 0 means the scan completed, including when high risks exist. Exit 2 indicates invalid arguments, report creation failure, unreadable Compose input or invalid expectations. Check informational findings for partial coverage.

**How do I run the tests?** Run `python3 -m unittest` in this directory. Tests create isolated temporary fixtures and do not need real credentials, repositories or containers.
