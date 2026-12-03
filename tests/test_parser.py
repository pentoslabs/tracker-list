from collections.abc import Callable

import pytest

from tracker_list.parser import ParseStats, parse_line, path_regex
from tracker_list.rules import NetworkRule

RuleFactory = Callable[[str], NetworkRule]


class TestHostRules:
    def test_bare_host_is_lowercased_and_anchored(self, rule: RuleFactory) -> None:
        parsed = rule("||Tracker.Example^")

        assert parsed.host == "tracker.example"
        assert parsed.is_bare_host
        assert parsed.trigger() == {"url-filter": r"^https?://([^/]+\.)?tracker\.example"}

    def test_third_party_host_is_not_bare_for_skipping_but_still_whole_host(self, rule: RuleFactory) -> None:
        parsed = rule("||optimizely.com^$3p")

        assert parsed.is_bare_host
        assert parsed.third_party is True
        assert parsed.trigger()["load-type"] == ["third-party"]


class TestPaths:
    def test_path_with_wildcard_and_separator(self, rule: RuleFactory) -> None:
        parsed = rule("||cdn.example/collect?*^")

        assert parsed.trigger()["url-filter"] == r"^https?://([^/]+\.)?cdn\.example/collect\?"

    def test_anything_on_the_host_then_a_path(self, rule: RuleFactory) -> None:
        parsed = rule("||connect.facebook.net^*/fbds.js$third-party")

        assert parsed.trigger()["url-filter"] == r"^https?://([^/]+\.)?connect\.facebook\.net/.*/fbds\.js"

    @pytest.mark.parametrize(
        ("adblock", "regex"),
        [("/pixel^", "/pixel"), ("/a*b", "/a.*b"), ("/x^y", "/x[^a-zA-Z0-9_.%-]y"), ("/*", "/"), ("/a|b", None)],
    )
    def test_path_regex(self, adblock: str, regex: str | None) -> None:
        assert path_regex(adblock) == regex


class TestOptions:
    def test_types_party_and_domains(self, rule: RuleFactory) -> None:
        trigger = rule("||cdn.example/collect$third-party,script,xhr,domain=shop.com|news.org").trigger()

        assert trigger["load-type"] == ["third-party"]
        assert trigger["resource-type"] == ["raw", "script"]
        assert trigger["if-domain"] == ["*news.org", "*shop.com"]

    def test_exception_for_first_party_loads(self, rule: RuleFactory) -> None:
        parsed = rule("@@||stats.example/ok/$~third-party")

        assert parsed.is_exception
        assert parsed.trigger()["load-type"] == ["first-party"]

    def test_match_case_keeps_the_path_case(self, rule: RuleFactory) -> None:
        trigger = rule("||t.example/Pixel$match-case").trigger()

        assert trigger["url-filter"] == r"^https?://([^/]+\.)?t\.example/Pixel"
        assert trigger["url-filter-is-case-sensitive"] is True


class TestSkippedLines:
    @pytest.mark.parametrize(
        ("line", "reason"),
        [
            ("example.com##.ad", "cosmetic"),
            ("/analytics.js", "not domain-anchored"),
            ("||a.example^$redirect=noopjs", "option redirect"),
            ("||a.example^$domain=a.com|~b.com", "mixed domain option"),
            ("||a.example^$~script", "option ~script"),
            ("||bad_host^", "bad host"),
        ],
    )
    def test_unsupported_lines_are_counted_by_reason(self, stats: ParseStats, line: str, reason: str) -> None:
        assert parse_line(line, stats) is None
        assert stats.skipped == {reason: 1}
        assert stats.kept == 0

    @pytest.mark.parametrize("line", ["! a comment", "[Adblock Plus 2.0]", "   "])
    def test_comments_and_headers_are_ignored_silently(self, stats: ParseStats, line: str) -> None:
        assert parse_line(line, stats) is None
        assert not stats.skipped
