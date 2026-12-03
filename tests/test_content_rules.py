from collections.abc import Callable

import pytest

from tracker_list.content_rules import build_content_rules, parent_domains, whole_host_blocks
from tracker_list.rules import ContentRule, NetworkRule

RuleFactory = Callable[[str], NetworkRule]


def url_filters(rules: list[ContentRule]) -> list[str]:
    return [str(rule["trigger"]["url-filter"]) for rule in rules]


class TestParentDomains:
    def test_lists_parents_without_the_top_level_domain(self) -> None:
        assert parent_domains("a.b.example.com") == ["b.example.com", "example.com"]

    def test_a_registrable_domain_has_none(self) -> None:
        assert parent_domains("example.com") == []


class TestWholeHostBlocks:
    def test_drops_hosts_a_parent_covers(self, rule: RuleFactory) -> None:
        rules = [rule("||example.net^"), rule("||sub.example.net^"), rule("||other.org^")]

        assert whole_host_blocks(rules) == {"example.net", "other.org"}

    def test_ignores_first_party_only_and_path_rules(self, rule: RuleFactory) -> None:
        rules = [rule("||first.example^$~third-party"), rule("||path.example/x")]

        assert whole_host_blocks(rules) == set()


class TestBuildContentRules:
    @pytest.fixture
    def rules(self, rule: RuleFactory) -> list[NetworkRule]:
        return [
            rule("@@||example.net/ok/"),
            rule("||example.net^"),
            rule("||sub.example.net^"),  # covered by example.net
            rule("||example.net/pixel"),  # inside a whole-host block
            rule("||other.org/track"),
            rule("||other.org/track"),  # duplicate
        ]

    def test_blocks_come_first_then_exceptions_and_allowed_hosts(self, rules: list[NetworkRule]) -> None:
        built = build_content_rules(rules, "block", allowed_hosts=["safe.example"])

        assert [rule["action"]["type"] for rule in built] == [
            "block",
            "block",
            "ignore-previous-rules",
            "ignore-previous-rules",
        ]
        assert url_filters(built)[-1] == r"^https?://([^/]+\.)?safe\.example"

    def test_redundant_and_duplicate_blocks_are_dropped(self, rules: list[NetworkRule]) -> None:
        filters = url_filters(build_content_rules(rules, "block", allowed_hosts=[]))

        assert r"^https?://([^/]+\.)?sub\.example\.net" not in filters
        assert r"^https?://([^/]+\.)?example\.net/pixel" not in filters
        assert filters.count(r"^https?://([^/]+\.)?other\.org/track") == 1

    def test_cookie_lists_apply_to_third_party_loads_only(self, rule: RuleFactory) -> None:
        built = build_content_rules([rule("||t.example^")], "block-cookies", allowed_hosts=[], third_party_only=True)

        assert built[0]["trigger"]["load-type"] == ["third-party"]
        assert built[0]["action"]["type"] == "block-cookies"
