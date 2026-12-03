"""A release: the five lists, their manifest, the checks before publishing, and the release notes."""

from dataclasses import asdict, dataclass, field
from datetime import datetime
from hashlib import sha256
from json import dumps
from pathlib import Path
from typing import Any
from zlib import MAX_WBITS, compressobj

from tracker_list.content_rules import build_content_rules
from tracker_list.parser import ParseStats, parse_line
from tracker_list.rules import ContentRule, NetworkRule
from tracker_list.sources import Source, header_value

# WebKit rejects a whole list above this many rules.
WEBKIT_RULE_LIMIT = 150_000
# A list may lose at most this share of its rules from one release to the next.
MAX_SHRINK = 0.30


@dataclass(frozen=True)
class SourceReport:
    name: str
    group: str
    version: str | None
    kept: int
    skipped: dict[str, int]


@dataclass(frozen=True)
class FileReport:
    file: str
    bytes: int
    sha256: str


@dataclass(frozen=True)
class ListReport:
    file: str
    rules: int
    bytes: int
    sha256: str
    # The same JSON, raw DEFLATE (RFC 1951): what apps download (Apple's COMPRESSION_ZLIB reads it).
    compressed: FileReport


@dataclass
class Manifest:
    version: str
    built: str
    sources: list[SourceReport] = field(default_factory=list)
    lists: dict[str, ListReport] = field(default_factory=dict)

    def to_json(self) -> str:
        return dumps(asdict(self), indent=2, ensure_ascii=False) + "\n"


class ReleaseError(Exception):
    """The lists can't be published (over WebKit's limit, or shrunk too much)."""


def parse_source(source: Source, text: str) -> tuple[list[NetworkRule], SourceReport]:
    """The rules of one source's text, and a report of what was kept and skipped."""
    stats = ParseStats()
    rules = [rule for line in text.splitlines() if (rule := parse_line(line, stats))]
    if source.skip_bare_hosts:
        plain = [rule for rule in rules if rule.is_bare_host and rule.third_party is None]
        stats.skipped["bare host (skipBareHosts)"] = len(plain)
        rules = [rule for rule in rules if not (rule.is_bare_host and rule.third_party is None)]
        stats.kept = len(rules)
    version = header_value(text, "Version") or header_value(text, "Last modified")
    report = SourceReport(source.name, source.group, version, stats.kept, dict(stats.skipped.most_common()))
    return rules, report


def assemble_lists(groups: dict[str, list[NetworkRule]], allowed_hosts: list[str]) -> dict[str, list[ContentRule]]:
    """The published lists, from the rules of each source group (trackers, ads, cryptominers)."""
    return {
        "trackers-cookies": build_content_rules(groups["trackers"], "block-cookies", allowed_hosts, True),
        "trackers-block": build_content_rules(groups["trackers"], "block", allowed_hosts),
        "ads-cookies": build_content_rules(groups["ads"], "block-cookies", allowed_hosts, True),
        "ads-block": build_content_rules(groups["ads"], "block", allowed_hosts),
        "cryptominers": build_content_rules(groups["cryptominers"], "block", allowed_hosts),
    }


def write_lists(lists: dict[str, list[ContentRule]], out: Path) -> dict[str, ListReport]:
    """Writes each list as compact JSON into `out`; refuses any list over WebKit's limit."""
    out.mkdir(parents=True, exist_ok=True)
    reports: dict[str, ListReport] = {}
    for name, rules in lists.items():
        if len(rules) > WEBKIT_RULE_LIMIT:
            raise ReleaseError(f"{name}: {len(rules)} rules, over WebKit's limit of {WEBKIT_RULE_LIMIT}")
        data = (dumps(rules, separators=(",", ":"), sort_keys=True) + "\n").encode()
        file = f"{name}.json"
        (out / file).write_bytes(data)
        reports[name] = ListReport(
            file, len(rules), len(data), sha256(data).hexdigest(), write_deflated(data, out, file)
        )
    return reports


def deflate(data: bytes) -> bytes:
    """Raw DEFLATE (no zlib or gzip header), as Apple's Compression framework expects."""
    compressor = compressobj(level=9, wbits=-MAX_WBITS)
    return compressor.compress(data) + compressor.flush()


def write_deflated(data: bytes, out: Path, file: str) -> FileReport:
    compressed = deflate(data)
    compressed_file = f"{file}.deflate"
    (out / compressed_file).write_bytes(compressed)
    return FileReport(compressed_file, len(compressed), sha256(compressed).hexdigest())


def version_for(built: datetime) -> str:
    return built.strftime("%Y.%m.%d.%H%M")


def shrunk_lists(manifest: Manifest, previous: dict[str, Any]) -> list[str]:
    """Lists that lost more than MAX_SHRINK of their rules since the `previous` manifest."""
    problems = []
    for name, report in manifest.lists.items():
        before = previous.get("lists", {}).get(name, {}).get("rules")
        if before and report.rules < before * (1 - MAX_SHRINK):
            problems.append(f"{name}: {before} → {report.rules} rules")
    return problems


def is_unchanged(manifest: Manifest, previous: dict[str, Any] | None) -> bool:
    """Whether every list (and its compressed copy) is byte for byte the previous release's."""
    if previous is None:
        return False
    previous_lists = previous.get("lists", {})
    return all(
        previous_lists.get(name, {}).get("sha256") == report.sha256
        and previous_lists.get(name, {}).get("compressed", {}).get("sha256") == report.compressed.sha256
        for name, report in manifest.lists.items()
    )


def _rule_change(previous_list: dict[str, Any] | None, rules: int) -> str:
    return f"{rules - previous_list['rules']:+d}" if previous_list else "new"


def release_notes(manifest: Manifest, previous: dict[str, Any] | None) -> str:
    """Markdown: each list's rules and the change since the last release, then the sources' versions."""
    previous_lists: dict[str, Any] = (previous or {}).get("lists", {})
    lines = ["| List | Rules | Change |", "| --- | ---: | ---: |"]
    lines += [
        f"| `{report.file}` | {report.rules:,} | {_rule_change(previous_lists.get(name), report.rules)} |"
        for name, report in manifest.lists.items()
    ]
    lines += ["", "Sources:", ""]
    lines += [f"- {source.name} {source.version}" for source in manifest.sources]
    return "\n".join(lines) + "\n"
