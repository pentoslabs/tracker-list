# tracker-list

Tracker, ad and cryptominer blocking lists for WebKit content blockers (`WKContentRuleList` on iOS and
macOS, Safari content blocker extensions), built every day from open filter lists. Made by
[PentosLabs](https://pentoslabs.io) for [Zen Search](https://zen-search.pentoslabs.io); usable by any app.

## Use it

The latest lists are always at:

```
https://github.com/pentoslabs/tracker-list/releases/latest/download/manifest.json
https://github.com/pentoslabs/tracker-list/releases/latest/download/<list>.json
```

| List | What it does |
| --- | --- |
| `trackers-cookies.json` | blocks trackers' cookies on third-party loads |
| `trackers-block.json` | blocks trackers outright |
| `ads-cookies.json` | blocks ad servers' cookies on third-party loads |
| `ads-block.json` | blocks ad servers outright |
| `cryptominers.json` | blocks cryptominers |

`manifest.json` has the version, each list's rule count, size and SHA-256 (check it after downloading), and
the version of every source. Each list is also published as `<list>.json.deflate`, raw DEFLATE (RFC 1951,
what Apple's `COMPRESSION_ZLIB` reads), about a tenth of the size: its file, size and SHA-256 are under
the list's `compressed` key. A typical setup: a "standard" level with `trackers-cookies`, `ads-cookies`
and `cryptominers`, and a "strict" one with `trackers-block`, `ads-block` and `cryptominers`.

Each list stays under WebKit's limit of 150,000 rules. Every rule's `url-filter` has the shape
`^https?://([^/]+\.)?<host>[<path>]`, so the lists can be read back, for example to count the trackers
blocked on a page. Exceptions (`ignore-previous-rules`) come after the blocks, as WebKit requires.

## Sources

| Source | Licence | Used for |
| --- | --- | --- |
| [EasyPrivacy](https://easylist.to/) | GPL-3.0-or-later or CC BY-SA 3.0 | trackers |
| [AdGuard Tracking Protection](https://github.com/AdguardTeam/AdguardFilters) | GPL-3.0 | trackers: its `$third-party` hosts and its path, option and exception rules |
| [EasyList](https://easylist.to/) | GPL-3.0-or-later or CC BY-SA 3.0 | ads |
| [NoCoin](https://github.com/hoshsadiq/adblock-nocoin-list) | MIT | cryptominers |

AdGuard's other ~96,000 plain hosts are left out: they're mostly single-site server-side tracking
proxies (`sgtm.example.com`) that would take the lists past WebKit's limit for little gain.

## How it's built

The `tracker_list` package (typed Python 3.12, managed with [uv](https://docs.astral.sh/uv/)) keeps the
network rules WebKit can express: domain-anchored `||host^`, `||host/path` and `||host^*/path`, with `third-party`, resource types,
`domain=` and `match-case`, and their `@@` exceptions. Cosmetic rules, regex rules and options like
`$redirect` or `$csp` are skipped and counted per source in the manifest. Blocks already covered by a
whole-host block of the same or a parent host are dropped.

```sh
uv sync                               # Python 3.12 and the locked dependencies
uv run tracker-list --cache cache     # download the sources (kept in cache/), build into dist/
uv run pytest                         # tests
uv run ruff check && uv run ruff format --check   # lint and format
uv run ty check                       # types
```

| Module | Does |
| --- | --- |
| `rules` | the model: a parsed network filter and the WebKit content rule it becomes |
| `parser` | Adblock syntax → rules, keeping what WebKit can express |
| `content_rules` | rules → a WebKit list: blocks, then exceptions; redundancies dropped |
| `sources` | `sources.json`, downloads (optionally cached) and `overrides/` |
| `release` | the five lists, the manifest, the checks before publishing, release notes |
| `__main__` | the command line ([Typer](https://typer.tiangolo.com/)) |

Every day a GitHub Action builds the lists and publishes a release when they've changed. It publishes
nothing if a list would go over WebKit's limit or shrink by more than 30% from the last release (a
broken upstream), and keeps the last 30 releases.

## Overrides

- `overrides/allow.txt`: hosts never blocked (when blocking breaks sites), one per line.
- `overrides/block.txt`: extra rules in Adblock syntax, added to the tracker lists.

A change to either ships in the next release, without touching the apps that use the lists.

## Licence

The lists and the converter are licensed under the [GNU GPL 3.0](LICENSE). They're derived from the
sources above, by The EasyList authors (https://easylist.to/), AdGuard and Hosh.
