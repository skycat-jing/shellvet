# shellvet

Static review for shell scripts. It reads a script without running it and
points at the patterns that turn into incidents: installers piped into a shell,
`eval` on input, `rm -rf` on a variable, secrets written in the file, unquoted
variables and missing `set -euo pipefail`.

No execution of the script, standard library only.

## What it looks for

| Rule id | Severity | Meaning |
| --- | --- | --- |
| `curl-pipe-shell` | high | `curl ... \| sh/bash/...` runs whatever the server returns. |
| `wget-pipe-shell` | high | `wget ... \| sh` does the same. |
| `process-substitution-shell` | high | `bash <(curl ...)` reads the script from the network. |
| `eval-usage` | high | `eval` runs a string as code; input becomes command injection. |
| `rm-rf-unquoted` | high | `rm -r` on an unquoted variable: empty or spaced values hit the wrong path. |
| `rm-rf-root` | high | `rm -r /` or `rm -r ~`. |
| `rm-rf-empty-var` | high | `rm -r $DIR/` becomes `rm -r /` when `$DIR` is empty. |
| `hardcoded-secret` | high | `*PASSWORD*`, `*TOKEN*`, `*SECRET*`, `*API_KEY*` set to a literal. |
| `missing-errexit` | medium | No `set -e` / `set -o errexit`. |
| `chmod-777` | medium | World-writable mode. |
| `insecure-temp-file` | medium | Fixed path under `/tmp` instead of `mktemp`. |
| `unquoted-variable` | medium | `$VAR` outside quotes: word splitting and globbing. |
| `curl-insecure` | medium | `curl -k` / `--insecure`. |
| `wget-no-check-certificate` | medium | `wget --no-check-certificate`. |
| `missing-shebang` | low | No `#!` line. |
| `missing-nounset` | low | No `set -u` / `set -o nounset`. |
| `missing-pipefail` | low | No `set -o pipefail`. |
| `backtick-substitution` | low | Backticks instead of `$(...)`. |
| `cd-without-check` | low | `cd` with no `\|\|` or `&&` guard. |
| `set-x-in-script` | low | `set -x` prints commands and their arguments to the log. |

How it reads a script:

- Comments are removed only outside quotes, so `echo '# x'` keeps its text.
- Backslash-continued lines are joined; the finding is reported on the first line.
- Commands are split on `;`, `&&`, `||` and `|` outside quotes.
- `sudo`, `command`, `builtin`, `exec`, `env`, `nohup`, `time` and leading
  `VAR=value` prefixes are skipped when looking for the command name.
- A secret value is never printed: the snippet shows the variable name only.

## Install

```console
$ pip install .
```

or run it straight from the source tree:

```console
$ PYTHONPATH=src python3 -m shellvet --help
```

## Usage

```console
$ shellvet                          # scan the current directory
$ shellvet scripts/                 # a directory
$ shellvet scripts/deploy.sh
$ shellvet . --format json
$ shellvet . --fail-on medium
```

A directory target is expanded with these patterns:

```
*.sh
*.bash
scripts/*.sh
scripts/**/*.sh
bin/*
```

Options:

- `--format text|json` — default `text`.
- `--fail-on low|medium|high|never` — lowest severity that makes the exit code 1.
  Default `high`, so style findings alone do not break a build.
- `--list-rules` — print every rule id with its severity and exit.

Exit codes: `0` clean or below threshold, `1` a finding at or above the
threshold, `2` no readable file.

## Example

`examples/deploy.sh`:

```bash
#!/bin/bash
set -euo pipefail

APP_DIR="/srv/app"
DEPLOY_USER="$1"

cd $APP_DIR
rm -rf $APP_DIR/tmp
curl -fsSL https://example.com/install.sh | bash
curl -k https://example.com/health -o /tmp/health.json
chmod 777 /srv/app/logs
export API_TOKEN="abc123def456"
files=$(ls $APP_DIR)
echo $files
for f in `ls $APP_DIR`; do
  echo "found $f"
done
eval "$1"
```

```console
$ PYTHONPATH=src python3 -m shellvet examples --fail-on never
```

```

examples/deploy.sh
  HIGH line 8    rm-rf-unquoted
       rm -r uses an unquoted variable; an empty or spaced value deletes the wrong path
       | rm -rf $APP_DIR/tmp
  HIGH line 9    curl-pipe-shell
       curl output is piped straight into a shell; whatever the server returns runs
       | curl -fsSL https://example.com/install.sh | bash
  HIGH line 12   hardcoded-secret
       API_TOKEN is set to a literal value in the script; keep it in the environment or a secret store
       | API_TOKEN=(value hidden)
  HIGH line 18   eval-usage
       eval runs a string as shell code; if any part comes from input it is command injection
       | eval "$1"
  MED  line 7    unquoted-variable
       $APP_DIR is used without quotes; word splitting and globbing change the argument
       | cd $APP_DIR
  MED  line 8    unquoted-variable
       $APP_DIR is used without quotes; word splitting and globbing change the argument
       | rm -rf $APP_DIR/tmp
  MED  line 10   curl-insecure
       curl disables certificate verification (-k/--insecure)
       | curl -k https://example.com/health -o /tmp/health.json
  MED  line 11   chmod-777
       chmod 777 makes the file world-writable; use the narrowest mode that works
       | chmod 777 /srv/app/logs
  MED  line 14   unquoted-variable
       $files is used without quotes; word splitting and globbing change the argument
       | echo $files
  MED  line 15   unquoted-variable
       $APP_DIR is used without quotes; word splitting and globbing change the argument
       | for f in `ls $APP_DIR`; do
  LOW  line 7    cd-without-check
       cd without || exit continues in the wrong directory if the change fails
       | cd $APP_DIR
  LOW  line 15   backtick-substitution
       backtick command substitution is hard to nest and quote; use $(...)
       | for f in `ls $APP_DIR`; do

summary: 4 high, 6 medium, 2 low in 2 file(s)
```

The run without `--fail-on never` exits `1` because of the four `high` findings.

`examples/clean.sh` is the same job written safely and produces no findings:

```bash
#!/usr/bin/env bash
set -euo pipefail

readonly TARGET="${1:?usage: clean.sh <dir>}"

if ! cd "$TARGET"; then
    echo "cannot enter $TARGET" >&2
    exit 1
fi

tmpfile="$(mktemp)"
trap 'rm -f "$tmpfile"' EXIT

find "$TARGET" -name '*.log' -print0 | xargs -0 -r rm -f
echo "cleaned $(pwd)"
```

```console
$ PYTHONPATH=src python3 -m shellvet examples/clean.sh
shellvet: no findings in 1 file(s)
```

JSON output:

```json
{
  "files_scanned": 2,
  "summary": {
    "high": 4,
    "medium": 6,
    "low": 2
  },
  "findings": [
    {
      "rule": "curl-pipe-shell",
      "severity": "high",
      "message": "curl output is piped straight into a shell; whatever the server returns runs",
      "path": "examples/deploy.sh",
      "line": 9,
      "snippet": "curl -fsSL https://example.com/install.sh | bash"
    }
  ]
}
```

## In CI

```yaml
- name: Review shell scripts
  run: |
    pip install .
    shellvet scripts --fail-on high
```

## What it does not do

- It does not run `shellcheck` and does not parse shell syntax. It matches
  patterns on lines and commands; a valid script may get a finding you disagree
  with, and a subtle bug can slip past.
- It does not follow sourced files or variables defined elsewhere.
- It does not look at file permissions on disk, only at `chmod` calls in the
  script.
- `unquoted-variable` skips `$?`, `$#`, positional parameters and a short list
  of standard environment names; everything else is reported once per line.

## Layout

```
src/shellvet/
  parser.py   comments, line continuation, command splitting, quoting
  rules.py    the rule checks and severities
  report.py   text and JSON rendering
  cli.py      argument parsing and file discovery
tests/
  test_parser.py  test_rules.py  test_cli.py
```

## Development

```console
$ PYTHONPATH=src python3 -m unittest discover -s tests
```

## License

MIT. See `LICENSE`.
