"""Rules shellvet applies to a shell script."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, List, Optional, Sequence

from .parser import Line, first_word, join_continuations, mask_quoted, split_commands

RULE_IDS = (
    "missing-shebang",
    "missing-errexit",
    "missing-nounset",
    "missing-pipefail",
    "curl-pipe-shell",
    "wget-pipe-shell",
    "process-substitution-shell",
    "eval-usage",
    "rm-rf-unquoted",
    "rm-rf-root",
    "rm-rf-empty-var",
    "hardcoded-secret",
    "chmod-777",
    "insecure-temp-file",
    "unquoted-variable",
    "backtick-substitution",
    "cd-without-check",
    "curl-insecure",
    "wget-no-check-certificate",
    "set-x-in-script",
)

RULE_SEVERITY: Dict[str, str] = {
    "missing-shebang": "low",
    "missing-errexit": "medium",
    "missing-nounset": "low",
    "missing-pipefail": "low",
    "curl-pipe-shell": "high",
    "wget-pipe-shell": "high",
    "process-substitution-shell": "high",
    "eval-usage": "high",
    "rm-rf-unquoted": "high",
    "rm-rf-root": "high",
    "rm-rf-empty-var": "high",
    "hardcoded-secret": "high",
    "chmod-777": "medium",
    "insecure-temp-file": "medium",
    "unquoted-variable": "medium",
    "backtick-substitution": "low",
    "cd-without-check": "low",
    "curl-insecure": "medium",
    "wget-no-check-certificate": "medium",
    "set-x-in-script": "low",
}

SECRET_NAME = re.compile(
    r"^(?:[A-Z0-9_]*_)?(?:PASSWORD|PASSWD|PASS|TOKEN|SECRET|API_KEY|APIKEY|PRIVATE_KEY|ACCESS_KEY|AUTH_KEY)$",
    re.IGNORECASE,
)
SECRET_ASSIGN = re.compile(
    r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(['\"]?)([^'\"\s]*)\2\s*$"
)
SHELL_NAMES = re.compile(r"^(?:sh|bash|zsh|dash|ksh|fish|ash)$")
UNQUOTED_VAR = re.compile(r"\$(?:\{)?[A-Za-z_][A-Za-z0-9_]*(?::?[-=+?][^}\s]*)?(?:\})?")
SHELL_META = re.compile(r"[\s;|&<>()$`'\"*?\[\]{}~]")
PLACEHOLDER = re.compile(r"^(?:x+|\*+|\.\.\.|changeme|password|secret|token|your[-_].*|<.*>|.*example.*)$", re.IGNORECASE)


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: str
    message: str
    path: str
    line: int
    snippet: str = ""

    def as_dict(self) -> dict:
        return {
            "rule": self.rule,
            "severity": self.severity,
            "message": self.message,
            "path": self.path,
            "line": self.line,
            "snippet": self.snippet,
        }


def _finding(rule: str, message: str, path: str, line: int, snippet: str = "") -> Finding:
    return Finding(
        rule=rule,
        severity=RULE_SEVERITY[rule],
        message=message,
        path=path,
        line=line,
        snippet=snippet.strip()[:120],
    )


def _unquoted_vars(command: str) -> List[str]:
    """Return named variables used outside quotes in a command."""
    found: List[str] = []
    quote: Optional[str] = None
    i = 0
    n = len(command)
    while i < n:
        ch = command[i]
        if quote == "'":
            if ch == "'":
                quote = None
            i += 1
            continue
        if quote == '"':
            if ch == "\\":
                i += 2
                continue
            if ch == '"':
                quote = None
            i += 1
            continue
        if ch == "'" or ch == '"':
            quote = ch
            i += 1
            continue
        if ch == "\\":
            i += 2
            continue
        if ch == "$":
            if i + 1 < n and command[i + 1] == "(":
                # $(...) command substitution: inspect the inner command too
                depth = 1
                j = i + 2
                while j < n and depth:
                    if command[j] == "(":
                        depth += 1
                    elif command[j] == ")":
                        depth -= 1
                    j += 1
                inner = command[i + 2:j - 1]
                found.extend(_unquoted_vars(inner))
                i = j
                continue
            match = UNQUOTED_VAR.match(command, i)
            if match:
                token = match.group(0)
                name = token[2:].lstrip("{").rstrip("}")
                if re.match(r"[A-Za-z_]", name) and name not in ("?",):
                    found.append(token)
                i = match.end()
                continue
        i += 1
    return found


def _is_assignment_only(command: str) -> bool:
    return bool(re.match(r"^\s*(?:export\s+|local\s+|readonly\s+|declare\s+(?:-\w+\s+)?)?[A-Za-z_][A-Za-z0-9_]*=", command)) and not re.search(
        r"\s(?:&&|\|\||;)", command
    )


def _has_quoted(command: str, needle: str) -> bool:
    return f'"{needle}"' in command or f"'{needle}'" in command


def analyse_script(text: str, path: str) -> List[Finding]:
    findings: List[Finding] = []
    lines = text.splitlines()

    shebang = lines[0].strip() if lines else ""
    if not shebang.startswith("#!"):
        findings.append(
            _finding(
                "missing-shebang",
                "no #! line; the script runs under whatever shell happens to invoke it",
                path,
                1,
            )
        )

    logical = join_continuations(text)
    has_errexit = False
    has_nounset = False
    has_pipefail = False

    for line in logical:
        for command in split_commands(line.text):
            masked = mask_quoted(command)
            head = first_word(command)

            if re.match(r"^set\b", head) or head == "set":
                if re.search(r"(?:^|\s)-[a-zA-Z]*e", masked) or "errexit" in masked or "-o errexit" in masked:
                    has_errexit = True
                if re.search(r"(?:^|\s)-[a-zA-Z]*u", masked) or "nounset" in masked:
                    has_nounset = True
                if "pipefail" in masked:
                    has_pipefail = True

            if head == "curl":
                if re.search(r"(?:^|\s)-[a-zA-Z]*k(?:[a-zA-Z]*|\s|$)|--insecure", masked):
                    findings.append(
                        _finding(
                            "curl-insecure",
                            "curl disables certificate verification (-k/--insecure)",
                            path,
                            line.number,
                            line.text,
                        )
                    )
                if re.search(r"\|\s*(?:sudo\s+)?(?:sh|bash)\b", masked) is None and re.search(
                    r"<\s*\(\s*curl\b", masked
                ):
                    pass

            if head == "wget":
                if "--no-check-certificate" in masked:
                    findings.append(
                        _finding(
                            "wget-no-check-certificate",
                            "wget disables certificate verification",
                            path,
                            line.number,
                            line.text,
                        )
                    )

            if re.search(r"(?:^|[\s(])eval\b", masked):
                findings.append(
                    _finding(
                        "eval-usage",
                        "eval runs a string as shell code; if any part comes from input it is command injection",
                        path,
                        line.number,
                        line.text,
                    )
                )

            if head == "rm":
                args = command[len("rm"):]
                recursive = re.search(r"(?:^|\s)-[a-zA-Z]*[rR]", args) is not None
                if recursive:
                    if re.search(r"(?:^|\s)(?:/|/\*|\$HOME|~)(?:\s|$)", masked):
                        findings.append(
                            _finding(
                                "rm-rf-root",
                                "rm -r targets the root or home directory",
                                path,
                                line.number,
                                line.text,
                            )
                        )
                    if re.search(r"\$\{?[A-Za-z_][A-Za-z0-9_]*\}?", command) and _unquoted_vars(command):
                        findings.append(
                            _finding(
                                "rm-rf-unquoted",
                                "rm -r uses an unquoted variable; an empty or spaced value deletes the wrong path",
                                path,
                                line.number,
                                line.text,
                            )
                        )
                    if re.search(r"(?:\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|\$\{[A-Za-z_][A-Za-z0-9_]*\})/\s*$", command):
                        findings.append(
                            _finding(
                                "rm-rf-empty-var",
                                "rm -r on $VAR/ expands to / when the variable is empty",
                                path,
                                line.number,
                                line.text,
                            )
                        )

            if head == "chmod" and re.search(r"(?:^|\s)(?:-R\s+)?(?:0?777|a\+rwx)\b", command):
                findings.append(
                    _finding(
                        "chmod-777",
                        "chmod 777 makes the file world-writable; use the narrowest mode that works",
                        path,
                        line.number,
                        line.text,
                    )
                )

            if re.search(r">\s*['\"]?/tmp/[A-Za-z0-9_.-]+['\"]?", masked) and "mktemp" not in masked:
                findings.append(
                    _finding(
                        "insecure-temp-file",
                        "a fixed path under /tmp is predictable and can be pre-created by another user; use mktemp",
                        path,
                        line.number,
                        line.text,
                    )
                )

            if "`" in command:
                findings.append(
                    _finding(
                        "backtick-substitution",
                        "backtick command substitution is hard to nest and quote; use $(...)",
                        path,
                        line.number,
                        line.text,
                    )
                )

            assign = SECRET_ASSIGN.match(command)
            if assign:
                name, _, value = assign.group(1), assign.group(2), assign.group(3)
                if SECRET_NAME.match(name) and value and not value.startswith("$") and not PLACEHOLDER.match(value):
                    findings.append(
                        _finding(
                            "hardcoded-secret",
                            f"{name} is set to a literal value in the script; keep it in the environment or a secret store",
                            path,
                            line.number,
                            f"{name}=(value hidden)",
                        )
                    )
                    continue

            if _is_assignment_only(command):
                continue

            for token in _unquoted_vars(command):
                if token in ("$?", "$#", "$!", "$$", "$0"):
                    continue
                if re.match(r"^\$[0-9@*]+$", token):
                    continue
                if re.match(r"^\$(?:PATH|IFS|HOME|USER|PWD|SHELL|TERM|LANG|TMPDIR)$", token):
                    continue
                if re.search(r"(?:^|[^=])\s*\[\[?\s", command) and token:
                    pass
                findings.append(
                    _finding(
                        "unquoted-variable",
                        f"{token} is used without quotes; word splitting and globbing change the argument",
                        path,
                        line.number,
                        line.text,
                    )
                )
                break

            if re.match(r"^\s*set\s+-[a-zA-Z]*x", masked):
                findings.append(
                    _finding(
                        "set-x-in-script",
                        "set -x prints every command and its arguments; secrets can end up in the log",
                        path,
                        line.number,
                        line.text,
                    )
                )

    for line in logical:
        flat = " ".join(line.text.split())
        if (
            re.match(r"^cd\s", flat)
            and "||" not in flat
            and "&&" not in flat
            and ";" not in flat
        ):
            findings.append(
                _finding(
                    "cd-without-check",
                    "cd without || exit continues in the wrong directory if the change fails",
                    path,
                    line.number,
                    line.text,
                )
            )
        if re.search(
            r"\bcurl\b.*\|\s*(?:sudo\s+)?(?:\S*/)?(?:sh|bash|zsh|dash|ksh)\b", flat
        ):
            findings.append(
                _finding(
                    "curl-pipe-shell",
                    "curl output is piped straight into a shell; whatever the server returns runs",
                    path,
                    line.number,
                    line.text,
                )
            )
        if re.search(
            r"\bwget\b.*\|\s*(?:sudo\s+)?(?:\S*/)?(?:sh|bash|zsh|dash|ksh)\b", flat
        ):
            findings.append(
                _finding(
                    "wget-pipe-shell",
                    "wget output is piped straight into a shell; whatever the server returns runs",
                    path,
                    line.number,
                    line.text,
                )
            )
        if re.search(
            r"(?:^|[\s(])(?:sudo\s+)?(?:sh|bash|zsh|dash|ksh)\s+<\s*\(\s*(?:curl|wget)\b", flat
        ):
            findings.append(
                _finding(
                    "process-substitution-shell",
                    "a shell reads its script from a process substitution fed by curl/wget",
                    path,
                    line.number,
                    line.text,
                )
            )

    if not has_errexit:
        findings.append(
            _finding(
                "missing-errexit",
                "no set -e / set -o errexit; a failed command does not stop the script",
                path,
                1,
            )
        )
    if not has_nounset:
        findings.append(
            _finding(
                "missing-nounset",
                "no set -u / set -o nounset; an unset variable silently expands to an empty string",
                path,
                1,
            )
        )
    if not has_pipefail:
        findings.append(
            _finding(
                "missing-pipefail",
                "no set -o pipefail; a failing command on the left of a pipe is ignored",
                path,
                1,
            )
        )

    return findings


def sort_findings(findings: Sequence[Finding]) -> List[Finding]:
    rank = {"low": 1, "medium": 2, "high": 3}
    return sorted(
        findings,
        key=lambda f: (-rank.get(f.severity, 0), f.path, f.line, f.rule),
    )
