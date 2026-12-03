#!/usr/bin/env python3
"""tracker-list: WebKit content rule lists built from open Adblock-syntax filter lists.

Downloads the sources in sources.json (or reads them from --cache), keeps the network rules WebKit can
express (domain-anchored `||host^`, `||host/path` and `||host^*/path`, with their options, and their `@@`
exceptions), applies overrides/, and writes into --out (dist/ by default):

  trackers-cookies.json  blocks trackers' cookies on third-party loads
  trackers-block.json    blocks trackers outright
  ads-cookies.json       blocks ad servers' cookies on third-party loads
  ads-block.json         blocks ad servers outright
  cryptominers.json      blocks cryptominers
  manifest.json          version, rule counts, SHA-256 of each list, and the sources' versions

Every rule's url-filter has the shape `^https?://([^/]+\\.)?<host>[<path>]`, so an app can read the lists
back (to count what's blocked on a page, say). Anything else (cosmetic rules, regex rules, $redirect,
$csp…) is skipped and counted per source in the manifest.

With --previous MANIFEST, a list that shrinks by more than MAX_SHRINK against that release fails the
build, so a broken upstream never gets published.

Usage: convert.py [--cache DIR] [--out DIR] [--previous MANIFEST]
Python 3 standard library only.
"""

from __future__ import annotations

import argparse
import collections
import datetime
import hashlib
import json
import pathlib
import re
import sys
import urllib.request
from dataclasses import dataclass, field

HERE = pathlib.Path(__file__).resolve().parent
DEFAULT_OUT = HERE / "dist"
# A list may lose at most this share of its rules from one release to the next.
MAX_SHRINK = 0.30

HOST_PREFIX = r"^https?://([^/]+\.)?"
# WebKit rejects a whole list above this many rules.
WEBKIT_RULE_LIMIT = 150_000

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
# Options that change nothing for a network block we can express.
NEUTRAL_OPTIONS = {"important", "all", "network"}
COSMETIC = re.compile(r"#[@?$%]?#|#\+js\(")
HOST = re.compile(r"^[a-z0-9.-]+$")
DOMAIN_OPTION = re.compile(r"^[a-z0-9.-]+$")


@dataclass(frozen=True)
class Rule:
    host: str
    path: str | None = None  # regex fragment after the host, already escaped
    exception: bool = False
    third_party: bool | None = None
    types: tuple[str, ...] = ()
    if_domains: tuple[str, ...] = ()
    unless_domains: tuple[str, ...] = ()
    case_sensitive: bool = False

    @property
    def is_bare_host(self) -> bool:
        """A plain `||host^`: blocks the host and its subdomains everywhere, whatever is loaded."""
        return not (self.exception or self.path or self.types or self.if_domains or self.unless_domains)

    def trigger(self) -> dict:
        trigger: dict = {"url-filter": HOST_PREFIX + re.escape(self.host).replace(r"\-", "-") + (self.path or "")}
        if self.case_sensitive:
            trigger["url-filter-is-case-sensitive"] = True
        if self.third_party is not None:
            trigger["load-type"] = ["third-party" if self.third_party else "first-party"]
        if self.types:
            trigger["resource-type"] = sorted(self.types)
        if self.if_domains:
            trigger["if-domain"] = ["*" + d for d in sorted(self.if_domains)]
        if self.unless_domains:
            trigger["unless-domain"] = ["*" + d for d in sorted(self.unless_domains)]
        return trigger


@dataclass
class Stats:
    kept: int = 0
    skipped: collections.Counter = field(default_factory=collections.Counter)


def path_regex(path: str) -> str | None:
    """An Adblock path (`/collect?*` or `/pixel^`) as a WebKit regex fragment; None if it can't be one."""
    path = path.rstrip("|")
    if path.endswith("^"):
        path = path[:-1]
    if "|" in path or not path:
        return None
    out = []
    for char in path:
        if char == "*":
            out.append(".*")
        elif char == "^":
            out.append("[^a-zA-Z0-9_.%-]")
        elif char in ".?+()[]{}\\$":
            out.append("\\" + char)
        else:
            out.append(char)
    regex = "".join(out)
    while regex.endswith(".*"):
        regex = regex[:-2]
    return regex or None


def parse(line: str, stats: Stats) -> Rule | None:
    """One Adblock line as a Rule, or None (counted in stats.skipped by reason)."""
    line = line.strip()
    if not line or line.startswith(("!", "[")):
        return None
    if COSMETIC.search(line):
        stats.skipped["cosmetic"] += 1
        return None
    exception = line.startswith("@@")
    if exception:
        line = line[2:]
    pattern, options = line, ""
    if "$" in line:
        pattern, options = line.rsplit("$", 1)
    if not pattern.startswith("||"):
        stats.skipped["not domain-anchored"] += 1
        return None
    body = pattern[2:].lower() if "match-case" not in options else pattern[2:]
    match = re.match(r"^([A-Za-z0-9.-]+)(.*)$", body)
    if not match:
        stats.skipped["bad host"] += 1
        return None
    host, rest = match.group(1).lower(), match.group(2)
    if not HOST.match(host) or "." not in host.strip("."):
        stats.skipped["bad host"] += 1
        return None
    host = host.strip(".")
    path = None
    if rest in ("", "^", "^|", "|", "^*", "*"):
        path = None
    elif rest.startswith("/"):
        path = path_regex(rest)
        if path is None and rest.strip("/^*|"):
            stats.skipped["unsupported path"] += 1
            return None
    elif rest.startswith("^") and rest[1:].startswith("/"):
        path = path_regex(rest[1:])
    elif rest.startswith(("^*", "*")) and rest.lstrip("^*").startswith("/"):
        # `||host^*/fbds.js`: anything on the host, then this path.
        tail = path_regex(rest.lstrip("^*"))
        path = "/.*" + tail if tail else None
    else:
        stats.skipped["unsupported path"] += 1
        return None

    third_party, types, if_domains, unless_domains, case_sensitive = None, [], [], [], False
    for option in filter(None, (o.strip() for o in options.split(","))):
        name, _, value = option.partition("=")
        name = name.lower()
        if name in ("third-party", "3p"):
            third_party = True
        elif name in ("~third-party", "~3p", "first-party", "1p"):
            third_party = False
        elif name in RESOURCE_TYPES:
            types.append(RESOURCE_TYPES[name])
        elif name in ("domain", "from") and value:
            for domain in value.lower().split("|"):
                negated = domain.startswith("~")
                domain = domain.lstrip("~")
                if not DOMAIN_OPTION.match(domain) or not domain.isascii():
                    stats.skipped["unsupported domain option"] += 1
                    return None
                (unless_domains if negated else if_domains).append(domain)
        elif name == "match-case":
            case_sensitive = True
        elif name in NEUTRAL_OPTIONS:
            continue
        else:
            stats.skipped[f"option {name}"] += 1
            return None
    if if_domains and unless_domains:
        stats.skipped["mixed domain option"] += 1
        return None
    stats.kept += 1
    return Rule(
        host=host,
        path=path,
        exception=exception,
        third_party=third_party,
        types=tuple(dict.fromkeys(types)),
        if_domains=tuple(sorted(set(if_domains))),
        unless_domains=tuple(sorted(set(unless_domains))),
        case_sensitive=case_sensitive,
    )


def covered_hosts(rules: list[Rule]) -> set[str]:
    """Hosts blocked whole by a bare rule, without those already covered by a parent host's rule."""
    bare = {rule.host for rule in rules if rule.is_bare_host and rule.third_party is not False}
    return {host for host in bare if not any(parent in bare for parent in parents(host))}


def parents(host: str) -> list[str]:
    """`a.b.example.com` → `b.example.com`, `example.com` (not the top-level domain)."""
    labels = host.split(".")
    return [".".join(labels[i:]) for i in range(1, len(labels) - 1)]


def content_rules(rules: list[Rule], action: str, allow: list[str], third_party_only: bool = False) -> list[dict]:
    """WebKit rules: every block first, then the exceptions (`ignore-previous-rules` must come last).
    Blocks already covered by a whole-host block of the same or a parent host are dropped."""
    whole = covered_hosts(rules)
    blocks, exceptions, seen = [], [], set()
    for rule in rules:
        if not rule.exception:
            redundant_bare = rule.is_bare_host and rule.host not in whole
            inside_whole = not rule.is_bare_host and (rule.host in whole or any(p in whole for p in parents(rule.host)))
            if redundant_bare or inside_whole:
                continue
        trigger = rule.trigger()
        if third_party_only and not rule.exception:
            trigger["load-type"] = ["third-party"]
        key = (rule.exception, json.dumps(trigger, sort_keys=True))
        if key in seen:
            continue
        seen.add(key)
        if rule.exception:
            exceptions.append({"trigger": trigger, "action": {"type": "ignore-previous-rules"}})
        else:
            blocks.append({"trigger": trigger, "action": {"type": action}})
    for host in allow:
        exceptions.append(
            {"trigger": Rule(host=host).trigger(), "action": {"type": "ignore-previous-rules"}}
        )
    return blocks + exceptions


def read_overrides(name: str) -> list[str]:
    path = HERE / "overrides" / name
    if not path.exists():
        return []
    lines = (line.strip() for line in path.read_text().splitlines())
    return [line for line in lines if line and not line.startswith(("#", "!"))]


def fetch(source: dict, cache: pathlib.Path | None) -> str:
    if cache:
        cached = cache / (hashlib.sha1(source["url"].encode()).hexdigest() + ".txt")
        if cached.exists():
            return cached.read_text(encoding="utf-8", errors="replace")
    request = urllib.request.Request(source["url"], headers={"User-Agent": "tracker-list (+https://github.com/pentoslabs/tracker-list)"})
    with urllib.request.urlopen(request, timeout=60) as response:
        text = response.read().decode("utf-8", errors="replace")
    if cache:
        cache.mkdir(parents=True, exist_ok=True)
        cached.write_text(text, encoding="utf-8")
    return text


def header_value(text: str, key: str) -> str | None:
    match = re.search(rf"^!\s*{re.escape(key)}:\s*(.+)$", text, re.MULTILINE)
    return match.group(1).strip() if match else None


def build(cache: pathlib.Path | None, out: pathlib.Path) -> dict:
    sources = json.loads((HERE / "sources.json").read_text())
    info: dict = {"built": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"), "sources": []}
    groups: dict[str, list[Rule]] = {}
    for group, entries in sources.items():
        rules: list[Rule] = []
        for source in entries:
            text = fetch(source, cache)
            stats = Stats()
            parsed = [rule for line in text.splitlines() if (rule := parse(line, stats))]
            if source.get("skipBareHosts"):
                # Plain `||host^` lines only; `||host^$third-party` trackers stay.
                plain = [rule for rule in parsed if rule.is_bare_host and rule.third_party is None]
                stats.skipped["bare host (skipBareHosts)"] = len(plain)
                parsed = [rule for rule in parsed if not (rule.is_bare_host and rule.third_party is None)]
                stats.kept = len(parsed)
            rules += parsed
            info["sources"].append(
                {
                    "name": source["name"],
                    "group": group,
                    "version": header_value(text, "Version") or header_value(text, "Last modified"),
                    "kept": stats.kept,
                    "skipped": dict(stats.skipped.most_common()),
                }
            )
        groups[group] = rules

    extra = Stats()
    groups["trackers"] += [rule for line in read_overrides("block.txt") if (rule := parse(line, extra))]
    allow = [host.lower() for host in read_overrides("allow.txt")]

    lists = {
        "trackers-cookies": content_rules(groups["trackers"], "block-cookies", allow, third_party_only=True),
        "trackers-block": content_rules(groups["trackers"], "block", allow),
        "ads-cookies": content_rules(groups["ads"], "block-cookies", allow, third_party_only=True),
        "ads-block": content_rules(groups["ads"], "block", allow),
        "cryptominers": content_rules(groups["cryptominers"], "block", allow),
    }
    out.mkdir(parents=True, exist_ok=True)
    info["lists"] = {}
    for name, rules in lists.items():
        if len(rules) > WEBKIT_RULE_LIMIT:
            sys.exit(f"{name}: {len(rules)} rules, over WebKit's limit of {WEBKIT_RULE_LIMIT}")
        data = (json.dumps(rules, separators=(",", ":"), sort_keys=True) + "\n").encode()
        (out / f"{name}.json").write_bytes(data)
        info["lists"][name] = {
            "file": f"{name}.json",
            "rules": len(rules),
            "bytes": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
        }
    return info


def release_notes(info: dict, previous: dict | None) -> str:
    """Markdown for a release: each list's rules (and the change since the last release), and the sources."""
    lines = ["| List | Rules | Change |", "| --- | ---: | ---: |"]
    for name, list_info in info["lists"].items():
        before = (previous or {}).get("lists", {}).get(name, {}).get("rules")
        change = f"{list_info['rules'] - before:+d}" if before is not None else "new"
        lines.append(f"| `{list_info['file']}` | {list_info['rules']:,} | {change} |")
    lines += ["", "Sources:", ""]
    lines += [f"- {source['name']} {source['version']}" for source in info["sources"]]
    return "\n".join(lines) + "\n"


def check_shrink(info: dict, previous: dict) -> list[str]:
    """Lists that lost more than MAX_SHRINK of their rules since `previous`."""
    problems = []
    for name, now in info["lists"].items():
        before = previous.get("lists", {}).get(name, {}).get("rules")
        if before and now["rules"] < before * (1 - MAX_SHRINK):
            problems.append(f"{name}: {before} → {now['rules']} rules")
    return problems


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--cache", type=pathlib.Path, help="read and keep downloaded sources here")
    parser.add_argument("--out", type=pathlib.Path, default=DEFAULT_OUT, help="where to write the lists")
    parser.add_argument("--previous", type=pathlib.Path, help="the last release's manifest.json, to compare")
    args = parser.parse_args()
    info = build(args.cache, args.out)
    built = datetime.datetime.fromisoformat(info["built"])
    info = {"version": built.strftime("%Y.%m.%d.%H%M"), **info}
    previous = json.loads(args.previous.read_text()) if args.previous and args.previous.exists() else None
    if previous:
        problems = check_shrink(info, previous)
        if problems:
            sys.exit("Lists shrank too much, not publishing:\n  " + "\n  ".join(problems))
    (args.out / "manifest.json").write_text(json.dumps(info, indent=2, ensure_ascii=False) + "\n")
    # For the release workflow: whether anything changed, and the release notes.
    unchanged = previous is not None and all(
        previous.get("lists", {}).get(name, {}).get("sha256") == list_info["sha256"]
        for name, list_info in info["lists"].items()
    )
    (args.out.parent / "unchanged").write_text("true\n" if unchanged else "false\n")
    (args.out.parent / "release-notes.md").write_text(release_notes(info, previous))
    print(f"tracker-list {info['version']}")
    for name, list_info in info["lists"].items():
        print(f"  {name}: {list_info['rules']} rules")
    for source in info["sources"]:
        print(f"  {source['name']} {source['version']}: kept {source['kept']}, skipped {sum(source['skipped'].values())}")


if __name__ == "__main__":
    main()
