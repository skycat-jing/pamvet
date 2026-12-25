"""Rules for pamvet: review of /etc/pam.d service stacks."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional, Set

from .parser import PamFile, PamLine, parse_service

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3}

RULE_SEVERITY: Dict[str, str] = {
    "auth-pam-permit": "high",
    "password-pam-permit": "high",
    "auth-unix-optional": "high",
    "unix-nullok": "high",
    "pam-exec": "high",
    "rootok-in-auth": "medium",
    "unix-weak-hash": "medium",
    "wheel-trust": "medium",
    "password-no-quality": "medium",
    "pwquality-weak-minlen": "medium",
    "account-pam-permit": "medium",
    "no-faillock": "low",
    "pam-tally2-deprecated": "low",
    "cracklib-deprecated": "low",
    "session-pam-permit": "low",
}

RULE_IDS = list(RULE_SEVERITY.keys())

PASSWORD_MODULES = {"pam_unix", "pam_sss", "pam_ldap", "pam_krb5", "pam_systemd_home"}
LOCKOUT_MODULES = {"pam_faillock", "pam_tally2", "pam_tally"}
QUALITY_MODULES = {"pam_pwquality", "pam_cracklib"}
WEAK_HASH_ARGS = {"md5", "sha256", "bigcrypt"}
MAX_INCLUDE_DEPTH = 8


@dataclass
class Finding:
    rule: str
    severity: str
    message: str
    line: int
    subject: str = ""
    service: str = ""

    def as_dict(self) -> Dict[str, str]:
        return {
            "rule": self.rule,
            "severity": self.severity,
            "message": self.message,
            "line": self.line,
            "subject": self.subject,
            "service": self.service,
        }


def _finding(rule: str, line: int, message: str, subject: str = "") -> Finding:
    return Finding(
        rule=rule,
        severity=RULE_SEVERITY[rule],
        message=message,
        line=line,
        subject=subject,
    )


def _line_subject(line: PamLine) -> str:
    return f"{line.type} {line.control} {line.module_name}"


def _arg_value(args: List[str], name: str) -> Optional[str]:
    prefix = name.lower() + "="
    for arg in args:
        if arg.lower().startswith(prefix):
            return arg.split("=", 1)[1]
    return None


def _has_arg(args: List[str], name: str) -> bool:
    target = name.lower()
    return any(arg.lower() == target for arg in args)


def _expand_modules(service: PamFile, services: Dict[str, str], depth: int = 0, seen: Optional[Set[str]] = None) -> Set[str]:
    """Module names reachable from a service through include/substack."""
    seen = seen or set()
    modules = {line.module_name for line in service.lines}
    if depth >= MAX_INCLUDE_DEPTH:
        return modules
    for target in service.includes:
        if target in seen or target not in services:
            continue
        seen.add(target)
        try:
            included = parse_service(services[target], target)
        except Exception:
            continue
        modules |= _expand_modules(included, services, depth + 1, seen)
    for line in service.lines:
        if line.control in ("include", "substack") and line.module_name in services:
            if line.module_name in seen:
                continue
            seen.add(line.module_name)
            try:
                included = parse_service(services[line.module_name], line.module_name)
            except Exception:
                continue
            modules |= _expand_modules(included, services, depth + 1, seen)
    return modules


def _check_line(line: PamLine) -> List[Finding]:
    findings: List[Finding] = []
    name = line.module_name
    subject = _line_subject(line)

    if name == "pam_permit":
        if line.type == "auth":
            findings.append(
                _finding(
                    "auth-pam-permit",
                    line.line,
                    "pam_permit succeeds without checking anything; auth with it lets anyone in",
                    subject,
                )
            )
        elif line.type == "password":
            findings.append(
                _finding(
                    "password-pam-permit",
                    line.line,
                    "pam_permit in the password stack lets anyone set a new password",
                    subject,
                )
            )
        elif line.type == "account":
            findings.append(
                _finding(
                    "account-pam-permit",
                    line.line,
                    "pam_permit in the account stack skips account expiry and lockout checks",
                    subject,
                )
            )
        elif line.type == "session":
            findings.append(
                _finding(
                    "session-pam-permit",
                    line.line,
                    "pam_permit in the session stack skips session setup and limits",
                    subject,
                )
            )
    if name == "pam_exec":
        findings.append(
            _finding(
                "pam-exec",
                line.line,
                "pam_exec runs an external command during authentication as root",
                subject,
            )
        )
    if name == "pam_unix":
        if line.type == "auth" and line.control in ("optional",):
            findings.append(
                _finding(
                    "auth-unix-optional",
                    line.line,
                    "auth optional pam_unix: a failed password check is ignored and login continues",
                    subject,
                )
            )
        if _has_arg(line.args, "nullok") or _has_arg(line.args, "nullok_secure"):
            findings.append(
                _finding(
                    "unix-nullok",
                    line.line,
                    "nullok accepts an account with an empty password",
                    subject,
                )
            )
        for arg in line.args:
            if arg.lower() in WEAK_HASH_ARGS:
                findings.append(
                    _finding(
                        "unix-weak-hash",
                        line.line,
                        f"pam_unix hash argument {arg} is weaker than yescrypt or sha512",
                        subject,
                    )
                )
                break
    if name == "pam_rootok" and line.type == "auth":
        findings.append(
            _finding(
                "rootok-in-auth",
                line.line,
                "pam_rootok lets uid 0 skip the password check in the auth stack",
                subject,
            )
        )
    if name == "pam_wheel" and _has_arg(line.args, "trust"):
        findings.append(
            _finding(
                "wheel-trust",
                line.line,
                "pam_wheel trust lets members of the group in without a password",
                subject,
            )
        )
    if name == "pam_pwquality":
        minlen = _arg_value(line.args, "minlen")
        if minlen is not None:
            try:
                if int(minlen) < 8:
                    findings.append(
                        _finding(
                            "pwquality-weak-minlen",
                            line.line,
                            f"minlen={minlen} allows passwords shorter than 8 characters",
                            subject,
                        )
                    )
            except ValueError:
                pass
    if name in ("pam_tally2", "pam_tally"):
        findings.append(
            _finding(
                "pam-tally2-deprecated",
                line.line,
                "pam_tally2 is replaced by pam_faillock on current distributions",
                subject,
            )
        )
    if name == "pam_cracklib":
        findings.append(
            _finding(
                "cracklib-deprecated",
                line.line,
                "pam_cracklib is superseded by pam_pwquality",
                subject,
            )
        )
    return findings


def analyse_text(text: str, service: str = "service", services: Optional[Dict[str, str]] = None) -> List[Finding]:
    parsed = parse_service(text, service)
    findings: List[Finding] = []
    for line in parsed.lines:
        findings.extend(_check_line(line))

    expanded = _expand_modules(parsed, services or {})

    auth_modules = {
        line.module_name
        for line in parsed.lines
        if line.type == "auth"
    }
    for name in expanded:
        if name in LOCKOUT_MODULES:
            auth_modules.add(name)
    first_auth = next((line.line for line in parsed.lines if line.type == "auth"), 1)
    first_password = next((line.line for line in parsed.lines if line.type == "password"), 1)
    if auth_modules and not (auth_modules & LOCKOUT_MODULES):
        findings.append(
            _finding(
                "no-faillock",
                first_auth,
                "the auth stack has no pam_faillock (or pam_tally2), so repeated failed passwords are not locked out",
                service,
            )
        )

    password_modules = {line.module_name for line in parsed.lines if line.type == "password"}
    for name in expanded:
        if name in QUALITY_MODULES:
            password_modules.add(name)
    if any(line.type == "password" for line in parsed.lines) and not (password_modules & QUALITY_MODULES):
        findings.append(
            _finding(
                "password-no-quality",
                first_password,
                "the password stack has no pam_pwquality (or pam_cracklib), so weak passwords are accepted",
                service,
            )
        )

    for finding in findings:
        finding.service = service
    return findings


def sort_findings(findings: List[Finding]) -> List[Finding]:
    return sorted(
        findings,
        key=lambda f: (-SEVERITY_RANK.get(f.severity, 0), f.service, f.line, f.rule),
    )
