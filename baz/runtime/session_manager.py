"""Per-scan sandbox session lifecycle."""

from __future__ import annotations

import asyncio
import contextlib
import inspect
import io
import logging
import os
import sys
import tarfile
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any

from agents.sandbox.entries import BaseEntry, LocalDir
from agents.sandbox.manifest import Environment, Manifest

from baz.config import load_settings
from baz.runtime.backends import backend_supports_bind_mounts, get_backend
from baz.runtime.caido_bootstrap import bootstrap_caido, start_proxy_fallback
from baz.runtime.caido_handle import CaidoBootstrapHandle
from baz.runtime.data_volume import volume_mount
from baz.runtime.deferred_session import DeferredSandboxClient, DeferredSandboxSession


if TYPE_CHECKING:
    from collections.abc import Awaitable

    from agents.sandbox.session import BaseSandboxSession

    from baz.runtime.status import StatusSink


logger = logging.getLogger(__name__)


# In-container Caido sidecar port (matches the image's caido-cli bind).
_CONTAINER_CAIDO_PORT = 48080

# In-container browser MCP ports: DevTools gateway and Playwright (see
# baz/browser/stack.py). Published at container creation; Docker cannot add a
# published port later.
_BROWSER_PORTS = (48081, 48082, 48083)  # devtools MCP, Playwright MCP, CDP relay


_SESSION_CACHE: dict[str, dict[str, Any]] = {}

# Manifest root inside the container; entry keys hang off this path.
_WORKSPACE_ROOT = "/workspace"

_PROTECTED_METADATA_NAMES = (".git", ".agents", ".codex")

# Extra files travel as one tar archive: a single upload plus one extraction
# inside the sandbox, instead of several round trips per file.
_EXTRA_FILE_ARCHIVE_REL = ".baz-extra-files.tar"
_EXTRA_FILE_ARCHIVE = f"{_WORKSPACE_ROOT}/{_EXTRA_FILE_ARCHIVE_REL}"
_EXTRA_FILE_EXTRACT_TIMEOUT_S = 120
_EXTRA_FILE_MODE = 0o644


def _host_identity_env() -> dict[str, str]:
    # Read the platform through a local so it is not narrowed to whichever OS is
    # type-checking: comparing sys.platform directly makes one of these branches
    # statically dead, and which one flips between Linux and macOS.
    platform_name: str = sys.platform
    # os.getuid/getgid do not exist on Windows; looked up so the module also
    # type-checks there.
    getuid = getattr(os, "getuid", None)
    getgid = getattr(os, "getgid", None)
    if platform_name != "linux" or getuid is None or getgid is None:
        return {}
    # Bind-mount ownership only needs mapping on Linux, where the container uid
    # must match the host's.
    return {"BAZ_HOST_UID": str(getuid()), "BAZ_HOST_GID": str(getgid())}


_RECON_KEYS = {
    "SHODAN_API_KEY": "shodan_api_key",
    "GITHUB_TOKEN": "github_token",
    "PDCP_API_KEY": "pdcp_api_key",
    # Google Play downloads of in-scope Android apps (skill asset_acquisition).
    "GOOGLE_PLAY_EMAIL": "google_play_email",
    "GOOGLE_PLAY_AAS_TOKEN": "google_play_aas_token",
}


def _recon_keys_env() -> dict[str, str]:
    """Recon API keys the agents use from the sandbox shell (only those configured)."""
    integrations = getattr(load_settings(), "integrations", None)
    env: dict[str, str] = {}
    for var, field in _RECON_KEYS.items():
        value = (getattr(integrations, field, None) or "").strip()
        if value:
            env[var] = value
    return env


def _data_mounts(backend_name: str) -> list[dict[str, Any]]:
    """The shared recon volume, so recon outlives the container (baz.runtime.data_volume)."""
    mount = volume_mount() if backend_name == "docker" else None
    return [mount] if mount else []


def build_bind_mounts(local_sources: list[dict[str, Any]]) -> list[dict[str, Any]]:
    bind_mounts: list[dict[str, Any]] = []
    for src in local_sources:
        ws_subdir = src.get("workspace_subdir") or ""
        host_path = src.get("source_path") or ""
        if not ws_subdir or not host_path:
            continue
        resolved = Path(host_path).expanduser().resolve()
        target = f"{_WORKSPACE_ROOT}/{ws_subdir}"
        read_only = bool(src.get("read_only"))
        bind_mounts.append({"source": str(resolved), "target": target, "read_only": read_only})
        if src.get("protect_metadata") and not read_only:
            bind_mounts.extend(_metadata_mounts(resolved, target))
    return bind_mounts


def build_manifest_entries(local_sources: list[dict[str, Any]]) -> dict[str | Path, BaseEntry]:
    entries: dict[str | Path, BaseEntry] = {}
    for src in local_sources:
        ws_subdir = src.get("workspace_subdir") or ""
        host_path = src.get("source_path") or ""
        if not ws_subdir or not host_path:
            continue
        entries[ws_subdir] = LocalDir(src=Path(host_path).expanduser().resolve())
    return entries


def _extra_file_rel_path(workspace_path: str) -> str | None:
    """Validate an extra-file target path and return it relative to /workspace.

    Only absolute paths under the workspace root are accepted; anything else
    (including ``..`` traversal segments) is rejected so callers cannot place
    orchestrator-provided content outside the sandbox workspace.
    """
    prefix = f"{_WORKSPACE_ROOT}/"
    if not workspace_path.startswith(prefix):
        return None
    rel = workspace_path[len(prefix) :].strip("/")
    if not rel or any(part in ("", ".", "..") for part in rel.split("/")):
        return None
    # Control characters would let a path break out of the single line it is
    # rendered on in the agent task, so the path is rejected rather than escaped.
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in rel):
        return None
    return rel


def _source_root_rels(local_sources: list[dict[str, Any]] | None) -> list[str]:
    """Workspace-relative roots the local sources occupy (e.g. ``["repo"]``)."""
    if not local_sources:
        return []
    return [
        str(src.get("workspace_subdir") or "").strip("/")
        for src in local_sources
        if src.get("workspace_subdir") and src.get("source_path")
    ]


def _collides_with_source_root(rel: str, source_roots: list[str]) -> bool:
    """True when an extra-file path would land on or inside a source tree.

    An exact match would replace the whole source tree with one file (a
    manifest ``entries`` key collision); a path nested under a source root
    would race the source upload; a path that is an ancestor of a source root
    would shadow the directory the source materializes into.
    """
    for root in source_roots:
        if not root:
            continue
        if rel == root or rel.startswith(f"{root}/") or root.startswith(f"{rel}/"):
            return True
    return False


def _extra_file_content(extra_file: dict[str, Any]) -> bytes | None:
    content = extra_file.get("content")
    if isinstance(content, bytes | bytearray):
        return bytes(content)
    if isinstance(content, str):
        return content.encode("utf-8")
    return None


def build_extra_file_archive(
    extra_files: list[dict[str, Any]],
    local_sources: list[dict[str, Any]] | None = None,
) -> bytes | None:
    """Pack extra files into one tar archive rooted at ``/workspace``.

    Each item is ``{"workspace_path": "/workspace/<rel>", "content": bytes|str}``
    and becomes a regular-file member at ``<rel>``. Extracting the archive as
    the sandbox user (see ``stage_extra_files``) leaves every file owned by
    that user, so the agent can edit it and create siblings. Invalid items —
    including paths that collide with a ``local_sources`` tree or with an
    earlier extra file — are skipped with a warning. Returns ``None`` when no
    valid file remains.
    """
    source_roots = _source_root_rels(local_sources)
    placed: list[str] = [_EXTRA_FILE_ARCHIVE_REL]
    buffer = io.BytesIO()
    mtime = int(time.time())
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as archive:
        for extra_file in extra_files:
            rel, content = _validated_extra_file(extra_file, source_roots + placed)
            if rel is None or content is None:
                continue
            placed.append(rel)
            info = tarfile.TarInfo(name=rel)
            info.size = len(content)
            info.mode = _EXTRA_FILE_MODE
            info.mtime = mtime
            archive.addfile(info, io.BytesIO(content))
    if len(placed) == 1:
        return None
    return buffer.getvalue()


def _validated_extra_file(
    extra_file: dict[str, Any], taken: list[str]
) -> tuple[str | None, bytes | None]:
    rel = _extra_file_rel_path(str(extra_file.get("workspace_path") or ""))
    content = _extra_file_content(extra_file)
    if rel is None or content is None:
        logger.warning(
            "Skipping invalid extra file entry (workspace_path=%r)",
            extra_file.get("workspace_path"),
        )
        return None, None
    if _collides_with_source_root(rel, taken):
        logger.warning(
            "Skipping extra file colliding with a local source tree or an "
            "earlier extra file (workspace_path=%r)",
            extra_file.get("workspace_path"),
        )
        return None, None
    return rel, content


async def stage_extra_files(session: BaseSandboxSession, archive: bytes) -> None:
    """Upload ``archive`` and unpack it under ``/workspace`` as the sandbox user.

    ``--no-same-owner`` keeps ownership with the extracting user even where
    the session runs as root, so the agent user can always write the files.
    """
    await session.write(Path(_EXTRA_FILE_ARCHIVE), io.BytesIO(archive))
    result = await session.exec(
        "sh",
        "-c",
        'tar --no-same-owner -xf "$1" -C "$2" && rm -f -- "$1"',
        "sh",
        _EXTRA_FILE_ARCHIVE,
        _WORKSPACE_ROOT,
        timeout=_EXTRA_FILE_EXTRACT_TIMEOUT_S,
    )
    if not result.ok():
        stderr = result.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(
            f"unpacking extra files in the sandbox failed (exit {result.exit_code}): {stderr}"
        )


def _metadata_mounts(tree: Path, target: str) -> list[dict[str, Any]]:
    mounts: list[dict[str, Any]] = []
    for name in _PROTECTED_METADATA_NAMES:
        metadata = tree / name
        if not metadata.is_dir() and not metadata.is_file():
            continue
        if not metadata.resolve().is_relative_to(tree):
            continue
        mounts.append({"source": str(metadata), "target": f"{target}/{name}", "read_only": True})
        gitdir = _gitdir_from_pointer(metadata) if metadata.is_file() else None
        if gitdir is not None and gitdir.exists() and gitdir.is_relative_to(tree):
            relative = gitdir.relative_to(tree).as_posix()
            mounts.append(
                {"source": str(gitdir), "target": f"{target}/{relative}", "read_only": True}
            )
    return mounts


def _gitdir_from_pointer(git_file: Path) -> Path | None:
    try:
        content = git_file.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    for line in content.splitlines():
        prefix, _, value = line.partition(":")
        if prefix.strip() == "gitdir" and value.strip():
            candidate = Path(value.strip()).expanduser()
            if not candidate.is_absolute():
                candidate = git_file.parent / candidate
            return candidate.resolve()
    return None


async def _resolve_extra_file_archive(
    extra_files: list[dict[str, Any]] | Awaitable[list[dict[str, Any]] | None] | None,
    local_sources: list[dict[str, Any]],
) -> bytes | None:
    files = await extra_files if inspect.isawaitable(extra_files) else extra_files
    return build_extra_file_archive(files, local_sources) if files else None


async def create_or_reuse(
    scan_id: str,
    *,
    image: str,
    local_sources: list[dict[str, Any]],
    extra_files: list[dict[str, Any]] | Awaitable[list[dict[str, Any]] | None] | None = None,
    status_sink: StatusSink | None = None,
    defer: bool = False,
    proxy: bool | None = None,
) -> dict[str, Any]:
    """Return the existing session bundle for ``scan_id`` or create a new one.

    ``proxy=False`` (default: the ``BAZ_PROXY`` setting) brings the sandbox up
    without the Caido proxy, as upstream Strix's no-proxy mode: nothing is
    routed through it and the bundle's ``caido_client`` is ``None``.

    Each ``local_sources`` entry exposes its host ``source_path`` at
    ``/workspace/<workspace_subdir>`` inside the container.

    Each ``extra_files`` entry (``{"workspace_path": "/workspace/<rel>",
    "content": bytes | str}``) lands as a regular, agent-writable file at its
    ``workspace_path`` on every backend: the files are uploaded as one archive
    and unpacked inside the sandbox right after bring-up. ``extra_files`` may
    also be an awaitable resolving to that list: provisioning starts at once and
    the files are awaited only when the sandbox is ready to receive them.
    """

    def report(phase: str) -> None:
        if status_sink is not None:
            status_sink(phase)

    cached = _SESSION_CACHE.get(scan_id)
    if cached is not None:
        logger.info("Reusing existing sandbox session for scan %s", scan_id)
        return cached

    backend_name = load_settings().runtime.backend
    backend = get_backend(backend_name)
    proxy = getattr(load_settings().runtime, "proxy", True) if proxy is None else proxy

    if backend_supports_bind_mounts(backend_name):
        bind_mounts = [*build_bind_mounts(local_sources), *_data_mounts(backend_name)]
        entries: dict[str | Path, BaseEntry] = {}
    else:
        bind_mounts = []
        entries = build_manifest_entries(local_sources)

    # Caido runs as an in-container sidecar; HTTP(S) traffic from any
    # process started via ``session.exec`` (the SDK's Shell tool, etc.)
    # picks up these env vars automatically. ``NO_PROXY`` keeps the
    # agent-browser CDP daemon's localhost traffic from looping back
    # through Caido.
    container_caido_url = f"http://127.0.0.1:{_CONTAINER_CAIDO_PORT}"
    manifest = Manifest(
        entries=entries,
        environment=Environment(
            value={
                "PYTHONUNBUFFERED": "1",
                "HOST_GATEWAY": "host.docker.internal",
                **_host_identity_env(),
                **_recon_keys_env(),
                **(_proxy_env(container_caido_url) if proxy else {_DISABLE_PROXY_ENV: "1"}),
            },
        ),
    )
    exposed_ports = (_CONTAINER_CAIDO_PORT, *_BROWSER_PORTS) if proxy else tuple(_BROWSER_PORTS)

    logger.info(
        "Creating sandbox session for scan %s (backend=%s, image=%s, proxy=%s)",
        scan_id,
        backend_name,
        image,
        "caido" if proxy else "off",
    )

    async def _bring_up() -> tuple[Any, Any]:
        report("Starting sandbox container")
        client, session = await _create_or_discard(
            backend(
                image=image,
                manifest=manifest,
                exposed_ports=exposed_ports,
                bind_mounts=bind_mounts,
                **(await _prepare_labels(backend_name, scan_id)),
            )
        )
        try:
            extra_file_archive = await _resolve_extra_file_archive(extra_files, local_sources)
            if extra_file_archive is not None:
                report("Placing workspace files")
                await stage_extra_files(session, extra_file_archive)
        except BaseException:
            await _discard_session(client, session)
            raise
        return client, session

    async def _caido_url(session: Any) -> str:
        report("Setting up the proxy")
        caido_endpoint = await session.resolve_exposed_port(_CONTAINER_CAIDO_PORT)
        scheme = "https" if caido_endpoint.tls else "http"
        host_caido_url = f"{scheme}://{caido_endpoint.host}:{caido_endpoint.port}"
        logger.debug("Caido host endpoint resolved: %s", host_caido_url)
        return host_caido_url

    def _caido(session: Any, host_caido_url: str) -> Any:
        return _bootstrap_or_fall_back(
            session, host_url=host_caido_url, container_url=container_caido_url
        )

    if defer:
        bring_up = asyncio.create_task(_bring_up(), name=f"sandbox-bring-up-{scan_id}")
        deferred = DeferredSandboxSession(
            bring_up,
            manifest=manifest,
            exposed_ports=exposed_ports,
        )

        async def _caido_when_up() -> Any:
            session = await deferred.resolve()
            return await _caido(session, await _caido_url(session))

        bundle = {
            "client": DeferredSandboxClient(deferred),
            "session": deferred,
            "caido_client": CaidoBootstrapHandle(
                asyncio.create_task(_caido_when_up(), name=f"caido-bootstrap-{scan_id}")
            )
            if proxy
            else None,
        }
        _SESSION_CACHE[scan_id] = bundle
        logger.info("Sandbox session for scan %s deferred and cached", scan_id)
        return bundle

    client, session = await _bring_up()
    bundle = {
        "client": client,
        "session": session,
        "caido_client": CaidoBootstrapHandle(
            asyncio.create_task(
                _caido(session, await _caido_url(session)), name=f"caido-bootstrap-{scan_id}"
            )
        )
        if proxy
        else None,
    }
    _SESSION_CACHE[scan_id] = bundle
    logger.info("Sandbox session for scan %s ready and cached", scan_id)
    return bundle


_DISABLE_PROXY_ENV = "BAZ_DISABLE_PROXY"


def _proxy_env(container_caido_url: str) -> dict[str, str]:
    """The proxy settings every sandbox process inherits while Caido is on."""
    return {
        "http_proxy": container_caido_url,
        "https_proxy": container_caido_url,
        "ALL_PROXY": container_caido_url,
        # Intelligence lookups are infrastructure, not target traffic:
        # vulnx/ProjectDiscovery, CISA KEV and advisory feeds should not
        # be captured, rate-limited or blocked by Caido. Routing them
        # through the proxy made every CVE lookup return the proxy's
        # 500 error page.
        "NO_PROXY": (
            "localhost,127.0.0.1,"
            "api.projectdiscovery.io,"
            "cveawg.mitre.org,"
            "nvd.nist.gov,"
            "services.nvd.nist.gov,"
            "www.cisa.gov,"
            "api.osv.dev,"
            "api.shodan.io,"
            "internetdb.shodan.io,"
            # Recon and 1-day sources (third-party data, never the target):
            # kept out of the proxy history testers read for target traffic.
            "crt.sh,"
            "web.archive.org,"
            "otx.alienvault.com,"
            "urlscan.io,"
            "api.hackertarget.com,"
            "sourcegraph.com,"
            "raw.githubusercontent.com,"
            "wordlists-cdn.assetnote.io,"
            "wordlists.assetnote.io,"
            "www.wpvulnerability.net,"
            "api.github.com,"
            "registry.npmjs.org,"
            "pypi.org,"
            "files.pythonhosted.org"
        ),
    }


MANAGED_LABEL = "baz.managed"
SCAN_LABEL = "baz.scan"


def container_labels(scan_id: str) -> dict[str, str]:
    """Labels every Baz sandbox carries, so stale ones can be found and removed."""
    return {MANAGED_LABEL: "1", SCAN_LABEL: scan_id}


async def _bootstrap_or_fall_back(session: Any, *, host_url: str, container_url: str) -> Any:
    try:
        return await bootstrap_caido(session, host_url=host_url, container_url=container_url)
    except Exception:
        # Without a working Caido the sandbox's proxy settings point at nothing
        # usable; keep traffic flowing, then surface the failure to the proxy
        # tools as before.
        await _start_pass_through(session)
        raise


async def _start_pass_through(session: Any) -> None:
    try:
        started = await start_proxy_fallback(session, port=_CONTAINER_CAIDO_PORT)
    except Exception:
        logger.exception("Pass-through proxy raised after the Caido bootstrap failed")
        return
    if started:
        logger.warning("Caido unavailable; sandbox traffic now uses a pass-through proxy")
    else:
        logger.error("Caido unavailable and the pass-through proxy did not start")


async def _prepare_labels(backend_name: str, scan_id: str) -> dict[str, Any]:
    """Reap stale sandboxes and return the label kwargs for a new one (Docker)."""
    if backend_name != "docker":
        return {}
    await asyncio.to_thread(reap_stale_containers, scan_id)
    return {"labels": container_labels(scan_id)}


def reap_stale_containers(scan_id: str | None = None) -> int:
    """Remove Baz sandboxes a previous process left behind. Never raises.

    Removes every stopped Baz container, and any running one for ``scan_id``:
    this process has no session for that scan yet (the cache is checked
    first), so a running container labelled with it belongs to a process that
    died before it could clean up — the resume case that used to stack up a
    new container per resume.
    """
    try:
        from baz.runtime.docker_connection import connect_docker  # noqa: PLC0415

        client = connect_docker()
    except Exception:  # noqa: BLE001 - reaping is housekeeping
        return 0
    removed = 0
    try:
        for container in client.containers.list(all=True, filters={"label": f"{MANAGED_LABEL}=1"}):
            labels = container.labels or {}
            stale = container.status in {"exited", "dead", "created"} or (
                scan_id is not None and labels.get(SCAN_LABEL) == scan_id
            )
            if not stale:
                continue
            try:
                container.remove(force=True)
                removed += 1
            except Exception:  # noqa: BLE001
                logger.debug("could not remove stale container %s", container.short_id)
    except Exception:  # noqa: BLE001
        logger.debug("stale container sweep failed", exc_info=True)
    finally:
        with contextlib.suppress(Exception):
            client.close()
    if removed:
        logger.info("Removed %d stale Baz sandbox container(s)", removed)
    return removed


_DISCARD_TASKS: set[asyncio.Task[None]] = set()


async def _create_or_discard(create: Awaitable[tuple[Any, Any]]) -> tuple[Any, Any]:
    pending = asyncio.ensure_future(create)
    try:
        return await asyncio.shield(pending)
    except asyncio.CancelledError:
        discard = asyncio.create_task(_discard_when_created(pending))
        _DISCARD_TASKS.add(discard)
        discard.add_done_callback(_DISCARD_TASKS.discard)
        raise


async def _discard_when_created(create: asyncio.Future[tuple[Any, Any]]) -> None:
    with contextlib.suppress(BaseException):
        client, session = await create
        await _discard_session(client, session)


async def _discard_session(client: Any, session: Any) -> None:
    """Best-effort teardown of a session that never made it into the cache."""
    try:
        await client.delete(session)
    except Exception:  # noqa: BLE001
        logger.warning("Discarding a half-started sandbox session failed", exc_info=True)


async def cleanup(scan_id: str) -> None:
    """Tear down ``scan_id``'s container and drop its cache entry.

    Best-effort: any error during ``client.delete`` is logged and
    swallowed. We never want a cleanup failure to prevent the next
    scan from starting; the worst case is a stranded container that
    Docker's normal reaping will catch on next ``docker prune``.

    Every blocking call is wrapped in a timeout so a stuck container
    or unresponsive Docker daemon cannot freeze the caller.
    """
    bundle = _SESSION_CACHE.pop(scan_id, None)
    if bundle is None:
        logger.debug("cleanup(%s): no cached session", scan_id)
        return

    caido_client = bundle.get("caido_client")
    if caido_client is not None:
        try:
            await asyncio.wait_for(caido_client.aclose(), timeout=15.0)
        except TimeoutError:
            logger.warning("cleanup(%s): caido_client.aclose() timed out", scan_id)
        except Exception:  # noqa: BLE001
            logger.debug("cleanup(%s): caido_client.aclose() raised", scan_id, exc_info=True)

    client = bundle["client"]
    try:
        await asyncio.wait_for(client.delete(bundle["session"]), timeout=120.0)
        logger.info("Cleaned up sandbox session for scan %s", scan_id)
    except TimeoutError:
        # A wedged daemon call: remove by label instead, off the event loop.
        logger.exception("cleanup(%s): delete timed out; force-removing by label", scan_id)
        await asyncio.to_thread(reap_stale_containers, scan_id)
    except Exception:
        logger.exception(
            "cleanup(%s): client.delete raised; container may need manual reaping",
            scan_id,
        )

    docker_client = getattr(client, "docker_client", None)
    if docker_client is not None:
        try:
            await asyncio.wait_for(asyncio.to_thread(docker_client.close), timeout=10.0)
        except TimeoutError:
            logger.debug("cleanup(%s): docker_client.close() timed out", scan_id)
        except Exception:  # noqa: BLE001
            logger.debug("cleanup(%s): docker_client.close() raised", scan_id, exc_info=True)
