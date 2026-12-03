"""Adblock filter syntax → NetworkRule, keeping only what WebKit content rules can express."""

from collections import Counter
from dataclasses import dataclass, field
from re import compile as compile_pattern

from tracker_list.rules import NetworkRule

# Adblock resource types → WebKit resource types.
RESOURCE_TYPES = {
    "script": "script",
    "image": "image",
    "stylesheet": "style-sheet",
    "font": "font",
    "media": "media",
    "xmlhttprequest": "raw",
    "xhr": "raw",
    "ping": "ping",
    "websocket": "websocket",
}
THIRD_PARTY_OPTIONS = {"third-party", "3p"}
FIRST_PARTY_OPTIONS = {"~third-party", "~3p", "first-party", "1p"}
DOMAIN_OPTIONS = {"domain", "from"}
# Options that change nothing for a network block we can express.
NEUTRAL_OPTIONS = {"important", "all", "network"}
# Patterns after the host that mean "anything on this host".
WHOLE_HOST_TAILS = {"", "^", "^|", "|", "^*", "*"}

COSMETIC = compile_pattern(r"#[@?$%]?#|#\+js\(")
HOST_AND_REST = compile_pattern(r"^([A-Za-z0-9.-]+)(.*)$")
VALID_HOST = compile_pattern(r"^[a-z0-9.-]+$")
REGEX_SPECIALS = set(".?+()[]{}\\$")
SEPARATOR_CLASS = "[^a-zA-Z0-9_.%-]"


@dataclass
class ParseStats:
    """How many lines became rules, and why the others didn't."""

    kept: int = 0
    skipped: Counter[str] = field(default_factory=Counter)

    def skip(self, reason: str) -> None:
        self.skipped[reason] += 1


class UnsupportedFilterError(Exception):
    """A line WebKit can't express; the message is the reason it's skipped."""


@dataclass
class ParsedOptions:
    third_party: bool | None = None
    resource_types: list[str] = field(default_factory=list)
    if_domains: list[str] = field(default_factory=list)
    unless_domains: list[str] = field(default_factory=list)
    case_sensitive: bool = False


def parse_line(line: str, stats: ParseStats) -> NetworkRule | None:
    """One Adblock line as a NetworkRule, or None: comments silently, unsupported lines counted in `stats`."""
    line = line.strip()
    if not line or line.startswith(("!", "[")):
        return None
    try:
        rule = _parse_filter(line)
    except UnsupportedFilterError as reason:
        stats.skip(str(reason))
        return None
    stats.kept += 1
    return rule


def path_regex(path: str) -> str | None:
    """An Adblock path (`/collect?*`, `/pixel^`) as a WebKit regex fragment; None if it can't be one."""
    path = path.rstrip("|").removesuffix("^")
    if not path or "|" in path:
        return None
    regex = "".join(_regex_for(char) for char in path)
    while regex.endswith(".*"):
        regex = regex.removesuffix(".*")
    return regex or None


def _regex_for(char: str) -> str:
    if char == "*":
        return ".*"
    if char == "^":
        return SEPARATOR_CLASS
    if char in REGEX_SPECIALS:
        return "\\" + char
    return char


def _parse_filter(line: str) -> NetworkRule:
    if COSMETIC.search(line):
        raise UnsupportedFilterError("cosmetic")
    is_exception = line.startswith("@@")
    pattern, options_text = _split_options(line.removeprefix("@@"))
    if not pattern.startswith("||"):
        raise UnsupportedFilterError("not domain-anchored")
    host, path = _parse_host_and_path(pattern.removeprefix("||"), keep_case="match-case" in options_text)
    options = _parse_options(options_text)
    return NetworkRule(
        host=host,
        path=path,
        is_exception=is_exception,
        third_party=options.third_party,
        resource_types=tuple(dict.fromkeys(options.resource_types)),
        if_domains=tuple(sorted(set(options.if_domains))),
        unless_domains=tuple(sorted(set(options.unless_domains))),
        case_sensitive=options.case_sensitive,
    )


def _split_options(line: str) -> tuple[str, str]:
    if "$" not in line:
        return line, ""
    pattern, options = line.rsplit("$", 1)
    return pattern, options


def _parse_host_and_path(body: str, keep_case: bool) -> tuple[str, str | None]:
    match = HOST_AND_REST.match(body if keep_case else body.lower())
    if not match:
        raise UnsupportedFilterError("bad host")
    host, rest = match.group(1).lower(), match.group(2)
    if not VALID_HOST.match(host) or "." not in host.strip("."):
        raise UnsupportedFilterError("bad host")
    return host.strip("."), _parse_path(rest)


def _parse_path(rest: str) -> str | None:
    if rest in WHOLE_HOST_TAILS:
        return None
    if rest.startswith("/"):
        path = path_regex(rest)
        if path is None and rest.strip("/^*|"):
            raise UnsupportedFilterError("unsupported path")
        return path
    if rest.startswith("^/"):
        return path_regex(rest[1:])
    if rest.startswith(("^*", "*")) and rest.lstrip("^*").startswith("/"):
        # `||host^*/fbds.js`: anything on the host, then this path.
        tail = path_regex(rest.lstrip("^*"))
        return f"/.*{tail}" if tail else None
    raise UnsupportedFilterError("unsupported path")


def _parse_options(text: str) -> ParsedOptions:
    options = ParsedOptions()
    for option in (part.strip() for part in text.split(",")):
        if option:
            _apply_option(option, options)
    if options.if_domains and options.unless_domains:
        raise UnsupportedFilterError("mixed domain option")
    return options


def _apply_option(option: str, options: ParsedOptions) -> None:
    name, _, value = option.partition("=")
    name = name.lower()
    if name in THIRD_PARTY_OPTIONS:
        options.third_party = True
    elif name in FIRST_PARTY_OPTIONS:
        options.third_party = False
    elif name in RESOURCE_TYPES:
        options.resource_types.append(RESOURCE_TYPES[name])
    elif name in DOMAIN_OPTIONS and value:
        _apply_domains(value, options)
    elif name == "match-case":
        options.case_sensitive = True
    elif name not in NEUTRAL_OPTIONS:
        raise UnsupportedFilterError(f"option {name}")


def _apply_domains(value: str, options: ParsedOptions) -> None:
    for entry in value.lower().split("|"):
        domain = entry.lstrip("~")
        if not VALID_HOST.match(domain) or not domain.isascii():
            raise UnsupportedFilterError("unsupported domain option")
        (options.unless_domains if entry.startswith("~") else options.if_domains).append(domain)
