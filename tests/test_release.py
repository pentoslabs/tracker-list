from collections.abc import Callable
from json import loads
from pathlib import Path
from typing import Any
from zlib import MAX_WBITS, decompress

import pytest

from tracker_list.release import (
    WEBKIT_RULE_LIMIT,
    Manifest,
    ReleaseError,
    is_unchanged,
    parse_source,
    release_notes,
    shrunk_lists,
    write_lists,
)
from tracker_list.rules import ContentRule
from tracker_list.sources import Source

ManifestFactory = Callable[[dict[str, int]], Manifest]


def previous_of(manifest: Manifest) -> dict[str, Any]:
    result: dict[str, Any] = loads(manifest.to_json())
    return result


class TestParseSource:
    @pytest.fixture
    def text(self) -> str:
        return "\n".join(["! Version: 42", "||plain.example^", "||tp.example^$third-party", "||path.example/x"])

    def test_reports_the_version_and_what_was_kept(self, text: str) -> None:
        source = Source("List", "https://example.org/list.txt", "MIT", "Someone", "trackers")

        rules, report = parse_source(source, text)

        assert report.version == "42"
        assert report.kept == 3
        assert {rule.host for rule in rules} == {"plain.example", "tp.example", "path.example"}

    def test_skip_bare_hosts_keeps_third_party_hosts(self, text: str) -> None:
        source = Source("List", "https://example.org/list.txt", "MIT", "Someone", "trackers", skip_bare_hosts=True)

        rules, report = parse_source(source, text)

        assert {rule.host for rule in rules} == {"tp.example", "path.example"}
        assert report.skipped["bare host (skipBareHosts)"] == 1


class TestWriteLists:
    def test_writes_compact_json_and_reports_it(self, tmp_path: Path) -> None:
        rules: list[ContentRule] = [{"trigger": {"url-filter": "x"}, "action": {"type": "block"}}]

        reports = write_lists({"trackers-block": rules}, tmp_path)

        written = (tmp_path / "trackers-block.json").read_bytes()
        assert loads(written) == rules
        assert reports["trackers-block"].rules == 1
        assert reports["trackers-block"].bytes == len(written)

    def test_writes_a_raw_deflate_copy_that_inflates_back(self, tmp_path: Path) -> None:
        rules: list[ContentRule] = [{"trigger": {"url-filter": "x"}, "action": {"type": "block"}}] * 50

        report = write_lists({"trackers-block": rules}, tmp_path)["trackers-block"].compressed

        compressed = (tmp_path / report.file).read_bytes()
        assert report.file == "trackers-block.json.deflate"
        assert report.bytes == len(compressed) < len((tmp_path / "trackers-block.json").read_bytes())
        assert decompress(compressed, -MAX_WBITS) == (tmp_path / "trackers-block.json").read_bytes()

    def test_refuses_a_list_over_webkits_limit(self, tmp_path: Path) -> None:
        rule: ContentRule = {"trigger": {"url-filter": "x"}, "action": {"type": "block"}}

        with pytest.raises(ReleaseError):
            write_lists({"huge": [rule] * (WEBKIT_RULE_LIMIT + 1)}, tmp_path)


class TestComparisonWithThePreviousRelease:
    def test_flags_lists_that_shrink_by_more_than_thirty_percent(self, manifest: ManifestFactory) -> None:
        previous = previous_of(manifest({"trackers-block": 1000, "ads-block": 1000}))

        problems = shrunk_lists(manifest({"trackers-block": 650, "ads-block": 900}), previous)

        assert problems == ["trackers-block: 1000 → 650 rules"]

    def test_same_hashes_mean_unchanged(self, manifest: ManifestFactory) -> None:
        current = manifest({"trackers-block": 1000})

        assert is_unchanged(current, previous_of(current))
        assert not is_unchanged(manifest({"trackers-block": 999}), previous_of(current))
        assert not is_unchanged(current, None)

    def test_release_notes_show_counts_changes_and_sources(self, manifest: ManifestFactory) -> None:
        previous = previous_of(manifest({"trackers-block": 1000}))

        notes = release_notes(manifest({"trackers-block": 1200, "cryptominers": 200}), previous)

        assert "| `trackers-block.json` | 1,200 | +200 |" in notes
        assert "| `cryptominers.json` | 200 | new |" in notes
