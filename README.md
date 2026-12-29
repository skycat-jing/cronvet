# cronvet

Static review of crontab files for commands that are risky to run unattended.

Cron jobs run without a terminal, often as root, with a minimal `PATH` and nobody
watching. `cronvet` reads user crontabs (5 time fields + command) and system
crontabs (5 time fields + user + command), then reports commands that download
and execute code, carry credentials, wipe wildcard paths, disable TLS checks, or
are scheduled in ways that will not work.

It is a single Python package with no dependencies beyond the standard library.

## Install

```bash
pip install .
```

Or run it from the source tree:

```bash
PYTHONPATH=src python3 -m cronvet /etc/crontab /etc/cron.d
```

## Usage

```bash
cronvet examples/vulnerable.crontab
cronvet /etc/cron.d --format json
cronvet backup.cron --fail-on medium
cronvet --list-rules
```

```
HIGH vulnerable.crontab:5      pipe-to-shell
       downloads and executes a script directly; a compromised endpoint runs arbitrary code as this user
       curl -s https://example.com/setup.sh | bash
HIGH vulnerable.crontab:5      secret-in-command
       credential value is written in the crontab; crontabs are world-readable in some setups and leak through backups
       --token=abc123secretvalue
...
summary: 5 high, 3 medium, 11 low in 7 entries from 1 file(s)
```

Options:

| Option | Description |
| --- | --- |
| `--format text\|json` | Output format (default `text`). |
| `--fail-on low\|medium\|high\|never` | Lowest severity that makes the exit code 1 (default `high`). |
| `--system` | Treat every file as a system crontab (user field present). |
| `--user` | Treat every file as a user crontab (no user field). |
| `--list-rules` | Print every rule id and severity, then exit. |

Without `--system` or `--user`, a file is treated as a system crontab when it
lives in a `cron.d` directory or is named `crontab` outside the spool
directories. Directories are scanned for files named `crontab`, `*.cron` and
`*.crontab`.

Exit codes: `0` no finding at or above `--fail-on`, `1` findings, `2` no
readable crontab files.

## Rules

| Rule | Severity | What it looks for |
| --- | --- | --- |
| `invalid-schedule` | high | Malformed time field, unknown `@macro`, missing command or user. |
| `pipe-to-shell` | high | `curl`/`wget` output piped into a shell or interpreter. |
| `secret-in-command` | high | `password=`, `--token=`, `api_key:` and similar literal values in the command. Variables such as `$TOKEN` are not flagged. |
| `dangerous-rm` | high | `rm -rf` of `/`, `~`, a wildcard or a variable path that can expand to empty. |
| `chmod-world-writable` | medium | `chmod 777`, `chmod a+w` and similar. |
| `tls-verification-disabled` | medium | `curl -k`, `wget --no-check-certificate`, `NODE_TLS_REJECT_UNAUTHORIZED=0`, `sslverify=false`. |
| `root-cron-job` | medium | System crontab entry that runs as `root` (or uid `0`). |
| `insecure-path` | medium | `PATH=` contains `.`, an empty entry, a relative path, or `/tmp`, `/var/tmp`, `/dev/shm`. |
| `http-url` | low | Plain `http://` URL in the command. |
| `noisy-output` | low | No output redirection and `MAILTO` is not set to `""`. |
| `relative-command` | low | Command does not start with an absolute path (cron uses a minimal `PATH`). |

## What it does not do

`cronvet` only reads text. It does not run the jobs, check whether the scripts
exist, verify file permissions on disk, or parse anacrontab, systemd timers or
`cron.daily` shell scripts. Comments and blank lines are ignored.

## Tests

```bash
PYTHONPATH=src python3 -m unittest discover -s tests
```

## License

MIT
