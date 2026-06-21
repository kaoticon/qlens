"""QLens / Scripts / Shared dotenv reader matching dotenvy's basic rules."""

from pathlib import Path
import re

KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]*$")
DOUBLE_ESCAPES = {
    "n": "\n",
    "r": "\r",
    "t": "\t",
    "\\": "\\",
    '"': '"',
}


def _parse_quoted(raw: str, quote: str, lineno: int) -> str:
    """Parse a single- or double-quoted value starting at ``raw[0]``."""
    out: list[str] = []
    index = 1
    length = len(raw)
    while index < length:
        char = raw[index]
        if quote == '"' and char == "\\":
            index += 1
            if index >= length:
                raise ValueError(f"Line {lineno}: dangling escape sequence")
            escaped = raw[index]
            out.append(DOUBLE_ESCAPES.get(escaped, "\\" + escaped))
            index += 1
            continue
        if char == quote:
            rest = raw[index + 1:].lstrip(" \t")
            if rest and not rest.startswith("#"):
                raise ValueError(f"Line {lineno}: unexpected trailing characters after closing quote")
            return "".join(out)
        out.append(char)
        index += 1
    raise ValueError(f"Line {lineno}: unterminated quoted value")


def _parse_unquoted(raw: str) -> str:
    """Strip inline whitespace-preceded comments and trailing spaces from an unquoted value."""
    for index, char in enumerate(raw):
        if char == "#" and index > 0 and raw[index - 1] in (" ", "\t"):
            return raw[:index].rstrip(" \t")
    return raw.rstrip(" \t")


def read_env(path: Path | str) -> dict[str, str]:
    """Read a UTF-8 environment file using dotenvy's basic parsing rules.

    Skips blank lines and full-line ``#`` comments, accepts an optional ``export ``
    prefix, supports single- and double-quoted values, strips inline comments
    preceded by whitespace in unquoted values, and rejects malformed lines or
    duplicate keys.
    """
    settings: dict[str, str] = {}
    text = Path(path).read_text(encoding="utf-8")
    for lineno, line in enumerate(text.splitlines(), start=1):
        stripped = line.lstrip(" \t")
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("export") and len(stripped) > 6 and stripped[6] in (" ", "\t"):
            stripped = stripped[6:].lstrip(" \t")
        key, separator, raw_value = stripped.partition("=")
        if not separator:
            raise ValueError(f"Line {lineno}: expected KEY=VALUE")
        key = key.strip(" \t")
        if not KEY_RE.fullmatch(key):
            raise ValueError(f"Line {lineno}: invalid variable name {key!r}")
        if key in settings:
            raise ValueError(f"Line {lineno}: duplicate variable {key!r}")
        value_start = raw_value.lstrip(" \t")
        if value_start.startswith(('"', "'")):
            value = _parse_quoted(value_start, value_start[0], lineno)
        else:
            value = _parse_unquoted(value_start)
        settings[key] = value
    return settings
