"""Builds a release of the lists: `python -m tracker_list [--cache DIR] [--out DIR] [--previous MANIFEST]`.

Writes into --out (dist/ by default) the five lists and manifest.json, and next to it two files for the
release workflow: `unchanged` ("true" when the lists are the previous release's) and `release-notes.md`.
Exits with an error (so the workflow publishes nothing) if a list goes over WebKit's limit or shrinks
by more than 30% against --previous.
"""

from argparse import ArgumentParser, Namespace
from datetime import datetime, timezone
from json import loads
from pathlib import Path
from typing import Any

from tracker_list.parser import ParseStats, parse_line
from tracker_list.release import (
    Manifest,
    ReleaseError,
    assemble_lists,
    is_unchanged,
    parse_source,
    release_notes,
    shrunk_lists,
    version_for,
    write_lists,
)
from tracker_list.rules import NetworkRule
from tracker_list.sources import fetch_text, load_sources, read_overrides

ROOT = Path(__file__).resolve().parent.parent
SOURCES_FILE = ROOT / "sources.json"
OVERRIDES = ROOT / "overrides"
DEFAULT_OUT = ROOT / "dist"
GROUPS = ("trackers", "ads", "cryptominers")


def parse_arguments() -> Namespace:
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--cache", type=Path, help="read and keep downloaded sources here")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT, help="where to write the lists")
    parser.add_argument("--previous", type=Path, help="the last release's manifest.json, to compare against")
    return parser.parse_args()


def build(cache: Path | None, out: Path) -> Manifest:
    built = datetime.now(timezone.utc)
    manifest = Manifest(version=version_for(built), built=built.isoformat(timespec="seconds"))
    groups: dict[str, list[NetworkRule]] = {group: [] for group in GROUPS}
    for source in load_sources(SOURCES_FILE):
        rules, report = parse_source(source, fetch_text(source, cache))
        groups[source.group] += rules
        manifest.sources.append(report)
    groups["trackers"] += extra_rules()
    allowed_hosts = [host.lower() for host in read_overrides(OVERRIDES / "allow.txt")]
    manifest.lists = write_lists(assemble_lists(groups, allowed_hosts), out)
    return manifest


def extra_rules() -> list[NetworkRule]:
    stats = ParseStats()
    return [rule for line in read_overrides(OVERRIDES / "block.txt") if (rule := parse_line(line, stats))]


def load_previous(path: Path | None) -> dict[str, Any] | None:
    if path is None or not path.exists():
        return None
    previous: dict[str, Any] = loads(path.read_text())
    return previous


def print_summary(manifest: Manifest) -> None:
    print(f"tracker-list {manifest.version}")
    for name, report in manifest.lists.items():
        print(f"  {name}: {report.rules} rules")
    for source in manifest.sources:
        print(f"  {source.name} {source.version}: kept {source.kept}, skipped {sum(source.skipped.values())}")


def main() -> None:
    arguments = parse_arguments()
    previous = load_previous(arguments.previous)
    try:
        manifest = build(arguments.cache, arguments.out)
    except ReleaseError as error:
        raise SystemExit(str(error)) from error
    if previous and (problems := shrunk_lists(manifest, previous)):
        raise SystemExit("Lists shrank too much, not publishing:\n  " + "\n  ".join(problems))
    (arguments.out / "manifest.json").write_text(manifest.to_json())
    workflow_files = arguments.out.parent
    (workflow_files / "unchanged").write_text(f"{str(is_unchanged(manifest, previous)).lower()}\n")
    (workflow_files / "release-notes.md").write_text(release_notes(manifest, previous))
    print_summary(manifest)


if __name__ == "__main__":
    main()
