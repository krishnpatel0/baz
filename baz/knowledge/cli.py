"""``baz knowledge build|status`` — manage the local knowledge library."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from baz.knowledge import store
from baz.knowledge.builder import build


def _say(line: str) -> None:
    sys.stdout.write(line + "\n")
    sys.stdout.flush()


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="baz knowledge",
        description=(
            "Build or inspect the local knowledge library: disclosed HackerOne reports "
            "and PayloadsAllTheThings, searchable by agents during a scan."
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True)
    build = sub.add_parser("build", help="Download public sources and build the library")
    build.add_argument("--csv", type=Path, help="Use a local hackerone-reports data.csv")
    build.add_argument("--writeups", type=Path, help="Import a directory of report JSON files")
    build.add_argument("--payloads", type=Path, help="Use a local PayloadsAllTheThings checkout")
    build.add_argument(
        "--no-fetch", action="store_true", help="Do not fetch report write-ups from hackerone.com"
    )
    build.add_argument("--per-class", type=int, default=40, help="Write-ups per weakness (40)")
    build.add_argument(
        "--min-upvotes", type=int, default=50, help="Also fetch every report with this many upvotes"
    )
    sub.add_parser("status", help="Show what the library holds")
    return parser


def run_knowledge(argv: list[str]) -> int:
    args = _parser().parse_args(argv)
    if args.command == "build":
        build(
            csv_path=args.csv,
            writeups_dir=args.writeups,
            payloads_dir=args.payloads,
            fetch=not args.no_fetch,
            per_class=args.per_class,
            min_upvotes=args.min_upvotes,
            log=_say,
        )
        return 0
    stats = store.stats()
    if stats is None:
        _say(store.NOT_BUILT)
        return 1
    _say(f"library: {store.db_path()}")
    for key, value in stats.items():
        _say(f"  {key}: {value}")
    _say("reports by class:")
    for name, count in store.class_counts() or []:
        _say(f"  {name:<24} {count}")
    return 0
