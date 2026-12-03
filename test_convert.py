"""Tests for convert.py: python3 -m unittest"""

import json
import unittest

import convert


def rule(line):
    return convert.parse(line, convert.Stats())


class ParseTests(unittest.TestCase):
    def test_bare_host(self):
        r = rule("||Tracker.Example^")
        self.assertEqual(r.host, "tracker.example")
        self.assertTrue(r.is_bare_host)
        self.assertEqual(r.trigger(), {"url-filter": r"^https?://([^/]+\.)?tracker\.example"})

    def test_options(self):
        r = rule("||cdn.example/collect?*^$third-party,script,xhr,domain=shop.com|news.org")
        t = r.trigger()
        self.assertEqual(t["url-filter"], r"^https?://([^/]+\.)?cdn\.example/collect\?")
        self.assertEqual(t["load-type"], ["third-party"])
        self.assertEqual(t["resource-type"], ["raw", "script"])
        self.assertEqual(t["if-domain"], ["*news.org", "*shop.com"])

    def test_exception(self):
        r = rule("@@||stats.example/ok/$~third-party")
        self.assertTrue(r.exception)
        self.assertEqual(r.trigger()["load-type"], ["first-party"])

    def test_skips_what_webkit_cannot_express(self):
        for line in [
            "example.com##.ad",
            "/analytics.js",
            "||a.example^$redirect=noopjs",
            "||a.example^$domain=a.com|~b.com",
            "||a.example^$~script",
            "/^https?:\\/\\/x/",
            "! comment",
        ]:
            self.assertIsNone(rule(line), line)


class ContentRulesTests(unittest.TestCase):
    def test_exceptions_last_and_redundant_rules_dropped(self):
        rules = [
            rule("@@||example.net/ok/"),
            rule("||example.net^"),
            rule("||sub.example.net^"),  # covered by example.net
            rule("||example.net/pixel"),  # covered by the whole-host block
            rule("||other.org/track"),
        ]
        out = convert.content_rules(rules, "block", allow=["safe.example"])
        filters = [r["trigger"]["url-filter"] for r in out]
        actions = [r["action"]["type"] for r in out]
        self.assertEqual(actions, ["block", "block", "ignore-previous-rules", "ignore-previous-rules"])
        self.assertIn(r"^https?://([^/]+\.)?example\.net", filters)
        self.assertNotIn(r"^https?://([^/]+\.)?sub\.example\.net", filters)
        self.assertEqual(filters[-1], r"^https?://([^/]+\.)?safe\.example")

    def test_cookie_lists_are_third_party_only(self):
        out = convert.content_rules([rule("||t.example^")], "block-cookies", allow=[], third_party_only=True)
        self.assertEqual(out[0]["trigger"]["load-type"], ["third-party"])
        self.assertEqual(json.loads(json.dumps(out))[0]["action"]["type"], "block-cookies")


class ShrinkTests(unittest.TestCase):
    def test_flags_lists_that_shrink_too_much(self):
        previous = {"lists": {"trackers-block": {"rules": 1000}, "ads-block": {"rules": 1000}}}
        now = {"lists": {"trackers-block": {"rules": 650}, "ads-block": {"rules": 900}}}
        self.assertEqual(convert.check_shrink(now, previous), ["trackers-block: 1000 → 650 rules"])


if __name__ == "__main__":
    unittest.main()
