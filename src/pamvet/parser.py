"""Parser for /etc/pam.d service files."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import List

VALID_TYPES = {"auth", "account", "password", "session"}
VALID_CONTROLS = {"required", "requisite", "sufficient", "optional", "include", "substack"}
VALID_FLAGS = {"-", "optional"}


class PamError(ValueError):
    """A PAM configuration line could not be parsed."""


@dataclass
class PamLine:
    line: int
    type: str
    control: str
    module: str
    args: List[str] = field(default_factory=list)

    @property
    def module_name(self) -> str:
        name = self.module.rsplit("/", 1)[-1]
        if name.endswith(".so"):
            name = name[:-3]
        return name

    @property
    def has_bracket_control(self) -> bool:
        return self.control.startswith("[")


@dataclass
class PamFile:
    service: str
    lines: List[PamLine] = field(default_factory=list)
    includes: List[str] = field(default_factory=list)

    def by_type(self, kind: str) -> List[PamLine]:
        return [line for line in self.lines if line.type == kind]


def _split(text: str) -> List[str]:
    fields: List[str] = []
    buffer: List[str] = []
    quoted = False
    for char in text:
        if quoted:
            if char == '"':
                quoted = False
            else:
                buffer.append(char)
        elif char == '"':
            quoted = True
        elif char in " \t\r\n":
            if buffer:
                fields.append("".join(buffer))
                buffer = []
        else:
            buffer.append(char)
    if quoted:
        raise PamError("unterminated quote")
    if buffer:
        fields.append("".join(buffer))
    return fields


def parse_service(text: str, service: str = "service") -> PamFile:
    result = PamFile(service=service)
    for number, raw in enumerate(text.splitlines(), 1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        try:
            fields = _split(stripped)
        except PamError as exc:
            raise PamError(f"line {number}: {exc}") from None
        head = fields[0].lower()
        if head in ("@include", "include"):
            if len(fields) < 2:
                raise PamError(f"line {number}: include without a file name")
            result.includes.append(fields[1])
            continue
        if head == "-":
            fields = fields[1:]
            if not fields:
                raise PamError(f"line {number}: empty line after dash prefix")
            head = fields[0].lower()
        if head not in VALID_TYPES:
            raise PamError(f"line {number}: unknown type {fields[0]!r}")
        if len(fields) < 3:
            raise PamError(f"line {number}: expected type, control, module")
        index = 1
        if fields[index].startswith("["):
            bracket: List[str] = []
            while index < len(fields):
                bracket.append(fields[index])
                if fields[index].endswith("]"):
                    index += 1
                    break
                index += 1
            if not bracket or not bracket[-1].endswith("]"):
                raise PamError(f"line {number}: unterminated [control] block")
            control = " ".join(bracket)
        else:
            control = fields[index].lower()
            if control not in VALID_CONTROLS:
                raise PamError(f"line {number}: unknown control {fields[index]!r}")
            index += 1
        if index >= len(fields):
            raise PamError(f"line {number}: missing module")
        module = fields[index]
        args = fields[index + 1 :]
        result.lines.append(
            PamLine(line=number, type=head, control=control, module=module, args=args)
        )
    return result


def control_value(control: str, action: str) -> Optional[str]:
    """Value for an action inside a [success=ok new_authtok_reqd=done] control."""
    if not control.startswith("["):
        return None
    inner = control.strip("[]").strip()
    for token in inner.split():
        key, _, value = token.partition("=")
        if key.lower() == action.lower():
            return value
    return None
