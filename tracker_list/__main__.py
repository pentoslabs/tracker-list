"""The command line: `uv run tracker-list [--cache DIR] [--out DIR] [--previous MANIFEST]`.

Writes into --out (dist/ by default) the five lists and manifest.json, and next to it two files for the
release workflow: `unchanged` ("true" when the lists are the previous release's) and `release-notes.md`.
Exits with an error (so the workflow publishes nothing) if a list goes over WebKit's limit or shrinks
by more than 30% against --previous.
"""

from datetime import UTC, datetime
from json import loads
from pathlib import Path
from typing import Annotated, Any

from typer import Exit, Option, Typer, echo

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

app = Typer(add_completion=False, help="Build a release of the tracker, ad and cryptominer lists for WebKit.")


@app.command()
def build_release(
    cache: Annotated[Path | None, Option(help="Read and keep downloaded sources here.")] = None,
    out: Annotated[Path, Option(help="Where to write the lists.")] = DEFAULT_OUT,
    previous: Annotated[Path | None, Option(help="The last release's manifest.json, to compare against.")] = None,
) -> None:
    """Download the sources, build the five lists and their manifest, and check them before publishing."""
    previous_manifest = load_previous(previous)
    try:
        manifest = build(cache, out)
    except ReleaseError as error:
        fail(str(error))
    if previous_manifest and (problems := shrunk_lists(manifest, previous_manifest)):
        fail("Lists shrank too much, not publishing:\n  " + "\n  ".join(problems))
    (out / "manifest.json").write_text(manifest.to_json())
    write_workflow_files(manifest, previous_manifest, out.parent)
    print_summary(manifest)


def build(cache: Path | None, out: Path) -> Manifest:
    built = datetime.now(UTC)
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


def write_workflow_files(manifest: Manifest, previous: dict[str, Any] | None, directory: Path) -> None:
    """`unchanged` and `release-notes.md`, which the release workflow reads."""
    (directory / "unchanged").write_text(f"{str(is_unchanged(manifest, previous)).lower()}\n")
    (directory / "release-notes.md").write_text(release_notes(manifest, previous))


def print_summary(manifest: Manifest) -> None:
    echo(f"tracker-list {manifest.version}")
    for name, report in manifest.lists.items():
        echo(f"  {name}: {report.rules} rules")
    for source in manifest.sources:
        echo(f"  {source.name} {source.version}: kept {source.kept}, skipped {sum(source.skipped.values())}")


def fail(message: str) -> None:
    echo(message, err=True)
    raise Exit(code=1)


if __name__ == "__main__":
    app()
