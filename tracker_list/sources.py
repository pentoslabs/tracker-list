"""Where the filters come from: sources.json, their downloads (optionally cached) and overrides/."""

from dataclasses import dataclass
from hashlib import sha1
from json import loads
from pathlib import Path
from re import MULTILINE, escape, search
from urllib.request import Request, urlopen

USER_AGENT = "tracker-list (+https://github.com/pentoslabs/tracker-list)"
DOWNLOAD_TIMEOUT_SECONDS = 60
COMMENT_PREFIXES = ("#", "!")


@dataclass(frozen=True)
class Source:
    name: str
    url: str
    license: str
    attribution: str
    group: str
    # Leaves out the plain `||host^` lines (keeps `$third-party` hosts and every other rule).
    skip_bare_hosts: bool = False


def load_sources(path: Path) -> list[Source]:
    """The sources in `path` (sources.json: group name → list of sources)."""
    groups: dict[str, list[dict[str, object]]] = loads(path.read_text())
    return [
        Source(
            name=str(entry["name"]),
            url=str(entry["url"]),
            license=str(entry["license"]),
            attribution=str(entry["attribution"]),
            group=group,
            skip_bare_hosts=bool(entry.get("skipBareHosts", False)),
        )
        for group, entries in groups.items()
        for entry in entries
    ]


def fetch_text(source: Source, cache: Path | None) -> str:
    """The source's text, from `cache` when it's there, else downloaded (and kept in `cache`)."""
    cached = cache / f"{sha1(source.url.encode()).hexdigest()}.txt" if cache else None
    if cached and cached.exists():
        return cached.read_text(encoding="utf-8", errors="replace")
    request = Request(source.url, headers={"User-Agent": USER_AGENT})
    with urlopen(request, timeout=DOWNLOAD_TIMEOUT_SECONDS) as response:
        text: str = response.read().decode("utf-8", errors="replace")
    if cached:
        cached.parent.mkdir(parents=True, exist_ok=True)
        cached.write_text(text, encoding="utf-8")
    return text


def header_value(text: str, key: str) -> str | None:
    """A filter list header like `! Version: 202612021605`."""
    match = search(rf"^!\s*{escape(key)}:\s*(.+)$", text, MULTILINE)
    return match.group(1).strip() if match else None


def read_overrides(path: Path) -> list[str]:
    """The non-comment lines of an overrides file, or nothing if it doesn't exist."""
    if not path.exists():
        return []
    lines = (line.strip() for line in path.read_text().splitlines())
    return [line for line in lines if line and not line.startswith(COMMENT_PREFIXES)]
