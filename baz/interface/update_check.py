"""Update notifications and self-update for the Baz CLI.

Follows the pattern used by tools like gh, uv, and pip: a background,
rate-limited (once per 24h) check against the release source, a cached
result in ``~/.baz``, a non-intrusive notice with the upgrade command
for the detected install method, and ``baz --update``. A git checkout
(how Baz is installed) compares itself with Baz's main branch and
fast-forwards to it; a standalone binary replaces itself.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import platform
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import zipfile
from pathlib import Path
from typing import cast

import requests
from rich.console import Console
from rich.prompt import Prompt

from baz.telemetry._common import get_version


logger = logging.getLogger(__name__)

# Releases come only from the fork this build is published to. The rename
# turned upstream's "usestrix/strix" into "Baz/baz" -- a repository nobody
# here controls, from which `baz --update` would have downloaded binaries.
GITHUB_REPO = "krishnpatel0/baz"
# Baz is not published to PyPI. Any package named "baz-agent" there belongs
# to someone else, so package-manager installs are never told to upgrade
# from it (a source checkout updates with `git pull`).
PYPI_PACKAGE: str | None = None
# A git checkout (the way Baz is installed) updates from here, whatever the
# checkout's own remotes are called: `origin` may well be upstream Strix.
SOURCE_URL = f"https://github.com/{GITHUB_REPO}.git"
SOURCE_BRANCH = "main"
GIT_TIMEOUT_SECONDS = 120
REBUILD_COMMAND = "docker build -f containers/Dockerfile -t baz-sandbox:dev ."
CHECK_INTERVAL_SECONDS = 24 * 60 * 60
REQUEST_TIMEOUT_SECONDS = 5

_CACHE_PATH = Path.home() / ".baz" / "update-check.json"

_background_thread: threading.Thread | None = None


def _is_disabled() -> bool:
    return bool(os.environ.get("BAZ_NO_UPDATE_CHECK")) or any(
        os.environ.get(key)
        for key in ("CI", "GITHUB_ACTIONS", "GITLAB_CI", "JENKINS_URL", "BUILDKITE", "CIRCLECI")
    )


def is_binary_install() -> bool:
    return bool(getattr(sys, "frozen", False))


def source_root() -> Path | None:
    """The git checkout this Baz runs from, or None for any other install."""
    root = Path(__file__).resolve().parents[2]
    if (root / ".git").exists() and (root / "pyproject.toml").is_file():
        return root
    return None


def _git(root: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603
        ["git", "-C", str(root), *args],  # noqa: S607
        capture_output=True,
        text=True,
        check=False,
        timeout=GIT_TIMEOUT_SECONDS,
    )


def _is_ancestor(root: Path, ancestor: str, descendant: str) -> bool:
    """Whether ``ancestor`` is already in ``descendant``'s history (False if unknown here)."""
    return _git(root, "merge-base", "--is-ancestor", ancestor, descendant).returncode == 0


def get_install_method() -> str:
    if is_binary_install():
        return "binary"
    if source_root() is not None:
        return "source"
    prefix = str(Path(sys.prefix)).replace("\\", "/")
    if "/pipx/" in prefix or prefix.endswith("/pipx"):
        return "pipx"
    if "/uv/tools/" in prefix:
        return "uv"
    return "pip"


def get_upgrade_command(method: str | None = None) -> str:
    method = method or get_install_method()
    commands = {
        "binary": "baz --update",
        "source": "uv run baz --update",
        "pipx": "pipx upgrade baz-agent",
        "uv": "uv tool upgrade baz-agent",
        "pip": "pip install --upgrade baz-agent",
    }
    return commands[method]


def _parse_version(value: str) -> tuple[int, ...] | None:
    parts = value.strip().lstrip("v").split(".")
    try:
        return tuple(int(part) for part in parts)
    except ValueError:
        return None


def _is_newer(latest: str, current: str) -> bool:
    latest_parts = _parse_version(latest)
    current_parts = _parse_version(current)
    if latest_parts is None or current_parts is None:
        return False
    return latest_parts > current_parts


def _fetch_latest_version() -> str | None:
    try:
        if is_binary_install():
            with requests.get(
                f"https://api.github.com/repos/{GITHUB_REPO}/releases/latest",
                timeout=REQUEST_TIMEOUT_SECONDS,
            ) as response:
                response.raise_for_status()
                tag = response.json().get("tag_name", "")
            return tag.lstrip("v") or None
        if PYPI_PACKAGE is None:
            return None
        with requests.get(
            f"https://pypi.org/pypi/{PYPI_PACKAGE}/json",
            timeout=REQUEST_TIMEOUT_SECONDS,
        ) as response:
            response.raise_for_status()
            version = response.json().get("info", {}).get("version")
        return str(version) if version else None
    except Exception:  # noqa: BLE001
        logger.debug("update check failed", exc_info=True)
        return None


def _fetch_asset_digest(version: str, filename: str) -> str | None:
    """Return the expected sha256 (hex) for a release asset, if the API provides one."""
    try:
        with requests.get(
            f"https://api.github.com/repos/{GITHUB_REPO}/releases/tags/v{version}",
            timeout=REQUEST_TIMEOUT_SECONDS,
        ) as response:
            response.raise_for_status()
            assets = response.json().get("assets", [])
        for asset in assets:
            if asset.get("name") == filename:
                digest = asset.get("digest") or ""
                if digest.startswith("sha256:"):
                    return digest.removeprefix("sha256:")
    except Exception:  # noqa: BLE001
        logger.debug("release asset digest lookup failed", exc_info=True)
    return None


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _read_cache() -> dict[str, object]:
    try:
        with _CACHE_PATH.open(encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict):
            return cast("dict[str, object]", data)
    except Exception:  # noqa: BLE001, S110
        pass  # nosec B110
    return {}


def _write_cache(**fields: object) -> None:
    try:
        cache = _read_cache()
        cache.update(fields)
        _CACHE_PATH.parent.mkdir(parents=True, exist_ok=True)
        _CACHE_PATH.write_text(json.dumps(cache), encoding="utf-8")
    except Exception:  # noqa: BLE001, S110
        pass  # nosec B110


def skip_version(version: str) -> None:
    """Remember not to prompt again for this version (newer releases still notify)."""
    _write_cache(skipped_version=version)


def _fetch_source_head() -> str | None:
    """The newest commit on Baz's main branch, without fetching anything into the checkout."""
    root = source_root()
    if root is None:
        return None
    try:
        result = _git(root, "ls-remote", SOURCE_URL, f"refs/heads/{SOURCE_BRANCH}")
    except (OSError, subprocess.SubprocessError):
        logger.debug("source update check failed", exc_info=True)
        return None
    head = result.stdout.split()[0] if result.returncode == 0 and result.stdout.strip() else ""
    return head or None


def _refresh_cache() -> None:
    if source_root() is not None and not is_binary_install():
        head = _fetch_source_head()
        if head:
            _write_cache(source_head=head, checked_at=time.time())
        return
    latest = _fetch_latest_version()
    if latest:
        _write_cache(latest_version=latest, checked_at=time.time())


def _source_update(cache: dict[str, object]) -> str | None:
    """``main@<sha>`` when Baz's main has commits this checkout does not, else None."""
    root = source_root()
    head = cache.get("source_head")
    if root is None or not isinstance(head, str) or not head:
        return None
    try:
        local = _git(root, "rev-parse", "HEAD").stdout.strip()
        if not local or head == local or _is_ancestor(root, head, local):
            return None
    except (OSError, subprocess.SubprocessError):
        return None
    return f"{SOURCE_BRANCH}@{head[:7]}"


def start_background_check() -> None:
    """Refresh the cached latest-version info in a daemon thread (at most once per 24h)."""
    global _background_thread  # noqa: PLW0603
    if _is_disabled():
        return
    cache = _read_cache()
    checked_at = cache.get("checked_at")
    if isinstance(checked_at, int | float) and time.time() - checked_at < CHECK_INTERVAL_SECONDS:
        return
    _background_thread = threading.Thread(target=_refresh_cache, daemon=True)
    _background_thread.start()


def get_available_update(*, respect_skip: bool = True) -> str | None:
    """Return the newer version from the cache, or None if up to date / unknown."""
    if _is_disabled():
        return None
    if _background_thread is not None:
        _background_thread.join(timeout=0.2)
    cache = _read_cache()
    if source_root() is not None and not is_binary_install():
        available = _source_update(cache)
        if available and respect_skip and cache.get("skipped_version") == available:
            return None
        return available
    latest = cache.get("latest_version")
    current = get_version()
    if not isinstance(latest, str) or current == "unknown" or not _is_newer(latest, current):
        return None
    if respect_skip and cache.get("skipped_version") == latest:
        return None
    return latest


def notify_update(console: Console) -> None:
    latest = get_available_update()
    if not latest:
        return
    console.print(
        f"[#eab308]A new version of Baz is available:[/] "
        f"[dim]{get_version()}[/] [dim]→[/] [bold #22c55e]{latest}[/]"
        f"  [dim]·[/]  [#60a5fa]{get_upgrade_command()}[/]"
    )
    console.print()


def run_package_upgrade(console: Console, method: str) -> bool:
    """Upgrade a package-manager install by running its upgrade command."""
    command = get_upgrade_command(method).split()
    console.print(f"[dim]Running[/] [#60a5fa]{' '.join(command)}[/]")
    try:
        result = subprocess.run(command, check=False)  # noqa: S603
    except OSError as e:
        console.print(f"[bold red]Update failed:[/] {e}")
        return False
    if result.returncode != 0:
        console.print(
            f"[bold red]Update failed[/] [dim](exit code {result.returncode}).[/] "
            f"Run it manually: [#60a5fa]{get_upgrade_command(method)}[/]"
        )
        return False
    console.print("[#22c55e]✓ baz updated — restart the scan to use the new version[/]")
    return True


def prompt_update_if_available(console: Console) -> bool:
    """Offer an interactive update before a scan starts.

    Returns True if Baz was updated (caller should re-exec / exit).
    """
    latest = get_available_update()
    if not latest or not sys.stdin.isatty() or not sys.stdout.isatty():
        return False
    console.print()
    console.print(
        f"[#eab308]A new version of Baz is available:[/] "
        f"[dim]{get_version()}[/] [dim]→[/] [bold #22c55e]{latest}[/]"
    )
    console.print(
        "[dim]  y — update now    n — not now (ask again next run)    s — skip this version[/]"
    )
    choice = Prompt.ask("Update baz?", choices=["y", "n", "s"], default="n")
    console.print()
    if choice == "s":
        skip_version(latest)
        return False
    if choice != "y":
        return False
    method = get_install_method()
    if method == "binary":
        return self_update(console, version=latest)
    if method == "source":
        return update_source_checkout(console)
    return run_package_upgrade(console, method)


def restart_env() -> dict[str, str]:
    """Environment for re-exec'ing the binary after a self-update.

    The PyInstaller bootloader marks its child process via environment
    variables (``_MEIPASS2`` on older versions, ``_PYI_*`` on 6.x) that
    point at the already-extracted archive of the *running* version. If
    they leak into the re-exec'd process, the new binary skips extraction
    and runs the old code, so the update never appears to take effect.
    Library-path variables the bootloader overrode are restored from the
    ``*_ORIG`` copies it saved.
    """
    env = {
        key: value
        for key, value in os.environ.items()
        if key != "_MEIPASS2" and not key.startswith("_PYI_")
    }
    for var in ("LD_LIBRARY_PATH", "DYLD_LIBRARY_PATH", "DYLD_FRAMEWORK_PATH"):
        orig = env.pop(f"{var}_ORIG", None)
        if orig is not None:
            env[var] = orig
        elif var in os.environ:
            env.pop(var, None)
    return env


def restart_after_update() -> None:
    """Replace the current process with the freshly updated binary."""
    os.execve(sys.executable, sys.argv, restart_env())  # noqa: S606  # nosec B606


def _release_target() -> str | None:
    raw_os = platform.system().lower()
    os_name = {"darwin": "macos", "linux": "linux", "windows": "windows"}.get(raw_os)
    arch = platform.machine().lower()
    arch = {"aarch64": "arm64", "amd64": "x86_64"}.get(arch, arch)
    if os_name is None:
        return None
    target = f"{os_name}-{arch}"
    supported = {
        "linux-x86_64",
        "linux-arm64",
        "macos-x86_64",
        "macos-arm64",
        "windows-x86_64",
    }
    return target if target in supported else None


def _download_and_replace(version: str, target: str, console: Console) -> bool:
    is_windows = target.startswith("windows")
    archive_ext = ".zip" if is_windows else ".tar.gz"
    filename = f"baz-{version}-{target}{archive_ext}"
    url = f"https://github.com/{GITHUB_REPO}/releases/download/v{version}/{filename}"
    binary_name = f"baz-{version}-{target}" + (".exe" if is_windows else "")
    current_exe = Path(sys.executable).resolve()

    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        archive_path = tmp_dir / filename
        console.print(f"[dim]Downloading[/] {url}")
        with requests.get(  # nosec B113
            url,
            stream=True,
            timeout=REQUEST_TIMEOUT_SECONDS * 12,
        ) as response:
            response.raise_for_status()
            with archive_path.open("wb") as f:
                for chunk in response.iter_content(chunk_size=1 << 20):
                    f.write(chunk)

        expected_digest = _fetch_asset_digest(version, filename)
        if expected_digest:
            actual_digest = _sha256_file(archive_path)
            if actual_digest != expected_digest:
                raise RuntimeError(
                    f"checksum mismatch for {filename}: "
                    f"expected sha256 {expected_digest}, got {actual_digest}"
                )
        else:
            console.print("[dim yellow]No published checksum available; skipping verification[/]")

        if is_windows:
            with zipfile.ZipFile(archive_path) as zf:
                zf.extract(binary_name, tmp_dir)
        else:
            with tarfile.open(archive_path, "r:gz") as tf:
                tf.extract(binary_name, tmp_dir, filter="data")

        new_binary = tmp_dir / binary_name
        new_binary.chmod(new_binary.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

        staged = current_exe.with_name(current_exe.name + ".new")
        try:
            shutil.copy2(new_binary, staged)
            if is_windows:
                # Windows can't replace a running executable in place; move it aside first.
                old = current_exe.with_name(current_exe.name + ".old")
                old.unlink(missing_ok=True)
                current_exe.rename(old)
                try:
                    staged.replace(current_exe)
                except Exception:
                    old.rename(current_exe)
                    raise
            else:
                staged.replace(current_exe)
        except Exception:
            staged.unlink(missing_ok=True)
            raise
    return True


def update_source_checkout(console: Console, root: Path | None = None) -> bool:  # noqa: PLR0911
    """Fast-forward a git checkout to Baz's main, then refresh what depends on it.

    Refuses on local changes and on a branch that has diverged from main, so
    nothing of the user's is ever overwritten. Python dependencies are synced
    only when they changed; a changed sandbox image is reported with the
    command that rebuilds it (a long build, so it is never started unasked).
    """
    root = root or source_root()
    if root is None or shutil.which("git") is None:
        console.print("[bold red]No git checkout (or no git) to update.[/]")
        return False
    try:
        dirty = _git(root, "status", "--porcelain", "--untracked-files=no").stdout.strip()
        if dirty:
            console.print(
                "[#eab308]You have uncommitted changes in the Baz checkout;[/] commit or "
                "stash them first ([#60a5fa]git stash[/]), then run the update again."
            )
            return False
        old = _git(root, "rev-parse", "HEAD").stdout.strip()
        console.print(f"[dim]Fetching {SOURCE_BRANCH} from[/] {SOURCE_URL}")
        fetched = _git(root, "fetch", "--quiet", SOURCE_URL, SOURCE_BRANCH)
        if fetched.returncode != 0:
            console.print(f"[bold red]Fetch failed:[/] {fetched.stderr.strip()[:300]}")
            return False
        new = _git(root, "rev-parse", "FETCH_HEAD").stdout.strip()
        if new == old or _is_ancestor(root, new, old):
            _write_cache(source_head=new, checked_at=time.time())
            console.print("[#22c55e]Baz is already up to date.[/]")
            return True
        merged = _git(root, "merge", "--ff-only", "FETCH_HEAD")
        if merged.returncode != 0:
            console.print(
                "[#eab308]This checkout has commits that are not on Baz's main, so it "
                "cannot simply move forward.[/] Merge it yourself: "
                "[#60a5fa]git merge FETCH_HEAD[/]"
            )
            return False
        commits = _git(root, "log", "--oneline", f"{old}..{new}").stdout.splitlines()
        changed = _git(root, "diff", "--name-only", old, new).stdout.splitlines()
    except (OSError, subprocess.SubprocessError) as e:
        console.print(f"[bold red]Update failed:[/] {e}")
        return False

    console.print(f"[#22c55e]✓ Updated Baz:[/] {len(commits)} new commit(s)")
    for line in commits[:10]:
        console.print(f"  [dim]{line}[/]")
    if len(commits) > 10:
        console.print(f"  [dim]... and {len(commits) - 10} more[/]")
    _sync_dependencies(console, root, changed)
    if any(path.startswith("containers/") for path in changed):
        console.print(
            "[#eab308]The sandbox image changed.[/] Rebuild it before the next scan, "
            f"from {root}: [#60a5fa]{REBUILD_COMMAND}[/]"
        )
    _write_cache(source_head=new, checked_at=time.time())
    console.print("[dim]Run your baz command again to use the new version.[/]")
    return True


def _sync_dependencies(console: Console, root: Path, changed: list[str]) -> None:
    """``uv sync`` when the dependency files changed (it can't replace a running baz.exe)."""
    if not {"pyproject.toml", "uv.lock"} & set(changed):
        return
    if shutil.which("uv") is None:
        console.print("[#eab308]Dependencies changed:[/] run [#60a5fa]uv sync[/] in the checkout.")
        return
    console.print("[dim]Dependencies changed; running uv sync[/]")
    try:
        result = subprocess.run(["uv", "sync"], cwd=root, check=False)  # noqa: S607
    except OSError:
        result = None
    if result is None or result.returncode != 0:
        console.print(
            "[#eab308]uv sync did not finish[/] (on Windows a running baz holds its "
            "files): run [#60a5fa]uv sync[/] in the checkout once baz has exited."
        )


def self_update(console: Console | None = None, version: str | None = None) -> bool:
    """Bring this Baz up to date: a git checkout pulls main, a binary replaces itself.

    Returns True on success. For package-manager installs this only
    prints the right upgrade command and returns False.
    """
    console = console or Console()
    if not is_binary_install() and source_root() is not None:
        return update_source_checkout(console)
    return _update_binary(console, version)


def _update_binary(console: Console, version: str | None) -> bool:
    """Replace the standalone binary with the latest release (or print the package command)."""
    if not is_binary_install():
        method = get_install_method()
        console.print(
            f"[#eab308]This Baz was installed via {method};[/] "
            f"upgrade it with: [#60a5fa]{get_upgrade_command(method)}[/]"
        )
        return False

    latest = version or _fetch_latest_version()
    if not latest:
        console.print("[bold red]Could not determine the latest Baz version.[/]")
        return False

    current = get_version()
    if current != "unknown" and not _is_newer(latest, current):
        console.print(f"[#22c55e]baz {current} is already the latest version.[/]")
        return True

    target = _release_target()
    if not target:
        console.print(
            f"[bold red]No prebuilt binary for this platform "
            f"({platform.system()}/{platform.machine()}).[/]"
        )
        return False

    try:
        _download_and_replace(latest, target, console)
    except Exception as e:  # noqa: BLE001
        logger.debug("self-update failed", exc_info=True)
        console.print(f"[bold red]Update failed:[/] {e}")
        console.print(
            "[dim]Download it manually from[/] "
            "[#60a5fa]https://github.com/krishnpatel0/baz/releases[/]"
        )
        return False

    _write_cache(latest_version=latest, checked_at=time.time())
    console.print(f"[#22c55e]✓ Updated baz to {latest}[/]")
    return True
