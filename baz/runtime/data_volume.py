"""One Docker volume for every scan's workspace data, so it outlives the container.

Every sandbox mounts the shared volume ``baz-data`` at ``/baz-data``:

```
/baz-data/
  runs/<run>/recon/       this run's recon;            /workspace/recon links here
  runs/<run>/pocs/        fetched public exploits;     /workspace/pocs links here
  runs/<run>/zeroday/     product source for 0-days;   /workspace/zeroday links here
  runs/<run>/apps/        downloaded mobile apps;      /workspace/apps links here
  runs/<run>/extra/       every other file or folder agents left in /workspace,
                          saved when the scan ends and put back on --resume
  targets/<key>/<domain>/ the last complete recon of each target domain;
                          /workspace/known links to targets/<key>
```

The container is still deleted when a scan exits; the data stays in the
volume. ``--resume`` starts a new container from the current image and links
the same folders back, so every file is where the agents left it. A new
scan of the same target (same program, or same apex for ``--target``) finds
the previous recon under ``/workspace/known`` and only refreshes what changed.

At the end of a scan, each domain whose recon finished (it has a
``SUMMARY.md``) is copied to ``targets/<key>/``. Run folders untouched for
``BAZ_DATA_KEEP_DAYS`` (30) days are removed; target folders are kept.
``BAZ_DATA_VOLUME`` names the volume (``off`` disables all of this).
"""

from __future__ import annotations

import contextlib
import logging
import os
import re
import shlex
from typing import Any


logger = logging.getLogger(__name__)

DATA_ROOT = "/baz-data"
DEFAULT_VOLUME = "baz-data"
# Workspace folders that live in the volume (linked into /workspace):
# recon output, fetched public exploits, product source for 0-day work, apps.
LINKED_DIRS = ("recon", "pocs", "zeroday", "apps")
# Top-level /workspace entries never copied as loose files: the links above,
# the known-recon link, and the program files staged fresh on every run.
_NOT_EXTRA = (*LINKED_DIRS, "known", "program")


def volume_name() -> str | None:
    """The shared volume's name, or None when disabled."""
    name = os.environ.get("BAZ_DATA_VOLUME", DEFAULT_VOLUME).strip()
    if name.lower() in {"", "0", "off", "false", "no"}:
        return None
    return name


def keep_days() -> int:
    try:
        return max(1, int(os.environ.get("BAZ_DATA_KEEP_DAYS", "30")))
    except ValueError:
        return 30


def volume_mount() -> dict[str, Any] | None:
    """The mount spec for the sandbox container (Docker backend)."""
    name = volume_name()
    if name is None:
        return None
    return {"source": name, "target": DATA_ROOT, "type": "volume", "read_only": False}


def safe_name(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "-", value).strip("-.")[:120] or "default"


def link_script(run_name: str, target_key: str, days: int) -> str:
    """Create this run's folders, link them into /workspace, restore loose files, prune."""
    run = f"{DATA_ROOT}/runs/{safe_name(run_name)}"
    target = f"{DATA_ROOT}/targets/{safe_name(target_key)}"
    q = shlex.quote
    run_dirs = "".join(f" {q(run + '/' + d)}" for d in (*LINKED_DIRS, "extra"))
    return "\n".join(
        [
            "set -e",
            f"sudo mkdir -p {q(target)}{run_dirs}",
            f'sudo chown "$(id -u):$(id -g)" {DATA_ROOT} {DATA_ROOT}/runs {DATA_ROOT}/targets '
            f"{q(run)} {q(target)}{run_dirs}",
            f"touch {q(run)}",
            # Each linked folder lives in the volume; anything already in the
            # container's copy moves there first.
            f"for d in {' '.join(LINKED_DIRS)}; do "
            '[ -d "/workspace/$d" ] && [ ! -L "/workspace/$d" ] && '
            f'cp -a "/workspace/$d/." {q(run)}/"$d"/ && rm -rf "/workspace/$d"; '
            f'ln -sfn {q(run)}/"$d" "/workspace/$d"; done',
            f"ln -sfn {q(target)} /workspace/known",
            # Loose files agents left in /workspace on an earlier run come back,
            # never over a file staged for this run.
            f"cp -an {q(run + '/extra')}/. /workspace/ 2>/dev/null || true",
            f"echo EXTRA $(ls -A {q(run + '/extra')} 2>/dev/null | wc -l)",
            f"find {DATA_ROOT}/runs -mindepth 1 -maxdepth 1 -type d -mtime +{int(days)} "
            f"! -name {q(safe_name(run_name))} -exec rm -rf {{}} + 2>/dev/null || true",
            # Report what earlier scans left: resumed recon and known target recon.
            f"echo RESUMED $(ls -1 {q(run + '/recon')} 2>/dev/null | tr '\\n' ' ')",
            f'for d in {q(target)}/*/; do [ -f "$d/SUMMARY.md" ] && '
            'echo KNOWN $(basename "$d") $(date -u -r "$d/SUMMARY.md" +%Y-%m-%d); done; true',
        ]
    )


def save_script(run_name: str, target_key: str) -> str:
    """Copy each finished domain's recon (it has SUMMARY.md) to the target folder."""
    run = f"{DATA_ROOT}/runs/{safe_name(run_name)}/recon"
    target = f"{DATA_ROOT}/targets/{safe_name(target_key)}"
    q = shlex.quote
    return (
        f'for d in {q(run)}/*/; do [ -f "$d/SUMMARY.md" ] || continue; '
        f'n=$(basename "$d"); rm -rf {q(target)}/"$n.tmp"; '
        f'cp -a "$d" {q(target)}/"$n.tmp" && rm -rf {q(target)}/"$n" && '
        f'mv {q(target)}/"$n.tmp" {q(target)}/"$n" && echo SAVED "$n"; done; true'
    )


def extras_script(run_name: str) -> str:
    """Copy the loose files and folders agents left in /workspace into the run's folder.

    Skips the linked folders, the program files, symlinks and mount points
    (local source trees mounted from the host are already on the host).
    """
    extra = f"{DATA_ROOT}/runs/{safe_name(run_name)}/extra"
    skip = "|".join(_NOT_EXTRA)
    q = shlex.quote
    return (
        f"mkdir -p {q(extra)}; n=0; for p in /workspace/* /workspace/.[!.]*; do "
        '[ -e "$p" ] || continue; [ -L "$p" ] && continue; '
        'b=$(basename "$p"); case "$b" in ' + skip + ") continue;; esac; "
        'mountpoint -q "$p" 2>/dev/null && continue; '
        f'rm -rf {q(extra)}/"$b" && cp -a "$p" {q(extra)}/"$b" && n=$((n+1)); '
        "done; echo EXTRA_SAVED $n"
    )


def parse_link_output(text: str) -> dict[str, Any]:
    resumed: list[str] = []
    known: dict[str, str] = {}
    extra = 0
    for line in text.splitlines():
        if line.startswith("RESUMED"):
            resumed = line.split()[1:]
        elif line.startswith("KNOWN"):
            parts = line.split()
            if len(parts) >= 3:
                known[parts[1]] = parts[2]
        elif line.startswith("EXTRA "):
            with contextlib.suppress(ValueError, IndexError):
                extra = int(line.split()[1])
    return {"resumed": resumed, "known": known, "extra": extra}


def task_note(state: dict[str, Any]) -> str:
    """Lines for the root task about recon earlier scans left behind."""
    lines: list[str] = []
    if state.get("resumed"):
        lines.append(
            "RESUMED RECON: /workspace/recon already holds this run's recon for "
            + ", ".join(state["resumed"])
            + ". Recon agents continue from those files and do not re-run finished checklist lines."
        )
    if state.get("resumed") or state.get("extra"):
        lines.append(
            "RESUMED WORKSPACE: /workspace/pocs (fetched exploits), /workspace/zeroday "
            "(product source), /workspace/apps and the files agents left in /workspace "
            "are back from the earlier session; continue from them."
        )
    if state.get("known"):
        known = ", ".join(f"{d} ({day})" for d, day in sorted(state["known"].items()))
        lines.append(
            f"PREVIOUS RECON of this target in /workspace/known/: {known}. Recon agents start "
            "from it: read its SUMMARY.md and lists, then refresh (new subdomains, new URLs, "
            "live status, Shodan) instead of starting from zero, and write the result to "
            "/workspace/recon/ as usual."
        )
    return "\n".join(lines)


async def _run(session: Any, script: str, timeout: float) -> str:
    # The scripts are built here from sanitised names, never from agent input.
    result = await session.exec(script, timeout=timeout, shell=["bash", "-c"])  # noqa: S604
    if result.exit_code != 0:
        raise RuntimeError(bytes(result.stderr).decode("utf-8", "replace")[-500:])
    return bytes(result.stdout).decode("utf-8", "replace")


async def link_run(session: Any, run_name: str, target_key: str) -> dict[str, Any]:
    """Set up this run's folders in the volume; returns what earlier scans left."""
    if volume_name() is None:
        return {}
    try:
        out = await _run(session, link_script(run_name, target_key, keep_days()), 60)
    except Exception as exc:  # noqa: BLE001 - recon still works in the container
        logger.warning("shared data volume not linked: %s", exc)
        return {}
    state = parse_link_output(out)
    logger.info(
        "Recon data in volume %s: run %s, resumed %s, known %s",
        volume_name(),
        run_name,
        state["resumed"],
        state["known"],
    )
    return state


async def finish_run(session: Any, run_name: str, target_key: str) -> list[str]:
    """Save the loose workspace files for --resume, and finished recon for later scans."""
    if volume_name() is None:
        return []
    try:
        out = await _run(session, extras_script(run_name), 60)
        logger.info("Workspace files kept for --resume: %s", out.strip())
    except Exception as exc:  # noqa: BLE001 - the linked folders are in the volume anyway
        logger.warning("could not keep loose workspace files: %s", exc)
    try:
        saved = await _run(session, save_script(run_name, target_key), 50)
    except Exception as exc:  # noqa: BLE001 - the run's own recon is still in the volume
        logger.warning("could not save target recon: %s", exc)
        return []
    names = [line.split()[1] for line in saved.splitlines() if line.startswith("SAVED")]
    if names:
        logger.info("Saved recon of %s for later scans of %s", names, target_key)
    return names
