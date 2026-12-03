"""Shared fixtures."""

from collections.abc import Callable

import pytest

from tracker_list.parser import ParseStats, parse_line
from tracker_list.release import FileReport, ListReport, Manifest
from tracker_list.rules import NetworkRule


@pytest.fixture
def stats() -> ParseStats:
    return ParseStats()


@pytest.fixture
def rule(stats: ParseStats) -> Callable[[str], NetworkRule]:
    """Parses a line that must become a rule."""

    def parse(line: str) -> NetworkRule:
        parsed = parse_line(line, stats)
        assert parsed is not None, f"{line!r} was skipped: {dict(stats.skipped)}"
        return parsed

    return parse


@pytest.fixture
def manifest() -> Callable[[dict[str, int]], Manifest]:
    """A manifest whose lists have these rule counts (and placeholder files and hashes)."""

    def make(rule_counts: dict[str, int]) -> Manifest:
        lists = {
            name: ListReport(
                file=f"{name}.json",
                rules=count,
                bytes=count * 100,
                sha256=f"sha-{name}-{count}",
                compressed=FileReport(f"{name}.json.deflate", count * 10, f"deflated-{name}-{count}"),
            )
            for name, count in rule_counts.items()
        }
        return Manifest(version="2026.12.03.0000", built="2026-12-03T00:00:00+00:00", lists=lists)

    return make
