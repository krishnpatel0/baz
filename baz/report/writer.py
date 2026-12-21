"""Artifact writers for Baz scan reports."""

from __future__ import annotations

import contextlib
import csv
import io
import json
import logging
import re
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast

from pygments.lexers import PythonLexer, get_lexer_by_name, guess_lexer
from pygments.lexers.special import TextLexer
from pygments.util import ClassNotFound

from baz.core.paths import run_record_path
from baz.evidence.store import (
    VULNERABILITIES_DIRNAME,
    bundle_record_file,
    curate_for_submission,
    raw_evidence_dir,
)


if TYPE_CHECKING:
    from pygments.lexer import Lexer

logger = logging.getLogger(__name__)

_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")

_FENCE_RE = re.compile(r"^```([^\n`]*)\r?\n(.*?)\r?\n?```$", re.DOTALL)
_BACKTICK_RUN = re.compile(r"`+")


def csv_safe(value: object) -> str:
    """Return ``value`` as a CSV cell a spreadsheet will not treat as a formula.

    Excel, LibreOffice and Sheets evaluate a cell whose first character is one of
    ``= + - @``, tab or carriage return. The :mod:`csv` module quotes CSV syntax
    but has no notion of formula triggers, so such a value reaches the cell intact
    and is executed on open (CWE-1236). Vulnerability titles quote text from the
    scanned target, which is exactly the attacker-influenced input this guards
    against.

    Prefixing with an apostrophe is the standard mitigation (OWASP): the rest of
    the cell is kept as literal text instead of being evaluated. Excel shows the
    apostrophe when it opens a ``.csv`` directly, which is cosmetic — the point is
    that nothing runs.
    """
    text = str(value)
    if text.startswith(_CSV_FORMULA_PREFIXES):
        return "'" + text
    return text


def safe_fence(content: str) -> str:
    """Return a backtick fence that ``content`` cannot break out of.

    Per CommonMark a fenced code block is closed only by a run of backticks at
    least as long as the opening fence. LLM-authored, attacker-influenced values
    (PoC scripts, code snippets) may contain their own ``` runs, so we open with
    a fence one backtick longer than the longest run inside ``content`` (never
    fewer than three). Everything in ``content`` then renders verbatim.
    """
    longest = max((len(m.group()) for m in _BACKTICK_RUN.finditer(content)), default=0)
    return "`" * max(3, longest + 1)


def parse_fenced_code(raw: str) -> tuple[str | None, str]:
    """Split an optionally fenced code string into ``(language, code)``.

    Agent-generated code fields (e.g. ``poc_script_code``) are stored wrapped in
    a markdown fence carrying the language, like ``` ```python\n...\n``` ```.
    Return the fence's language tag and the inner code, or ``(None, raw)`` when
    the value isn't fenced.
    """
    match = _FENCE_RE.match(raw.strip())
    if not match:
        return None, raw
    info = match.group(1).strip()
    language = info.split()[0] if info else None
    return (language or None), match.group(2)


def resolve_lexer(language: str | None, code: str) -> Lexer:
    """Pick a pygments lexer for ``code``.

    Prefer the explicit fence ``language`` when it names a known lexer, otherwise
    auto-detect from the source. Fall back to Python when detection is
    inconclusive, since legacy (unfenced) PoC scripts are Python.
    """
    if language:
        try:
            return get_lexer_by_name(language)
        except ClassNotFound:
            pass
    try:
        lexer = guess_lexer(code)
    except ClassNotFound:
        return cast("Lexer", PythonLexer())
    # ``guess_lexer`` returns the plain-text lexer when it can't detect anything.
    if isinstance(lexer, TextLexer):
        return cast("Lexer", PythonLexer())
    return lexer


def guess_language_name(code: str) -> str:
    """Return a markdown fence tag for ``code``, defaulting to ``python`` when
    auto-detection is inconclusive."""
    try:
        lexer = guess_lexer(code)
    except ClassNotFound:
        return "python"
    if isinstance(lexer, TextLexer) or not lexer.aliases:
        return "python"
    return str(lexer.aliases[0])


def read_run_record(run_dir: Path) -> dict[str, Any]:
    path = run_record_path(run_dir)
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"run.json at {path} is unreadable: {exc}") from exc
    if not isinstance(data, dict):
        raise TypeError(f"run.json at {path} is not an object")
    return data


def write_run_record(run_dir: Path, run_record: dict[str, Any]) -> None:
    atomic_write_text(
        run_record_path(run_dir),
        json.dumps(run_record, ensure_ascii=False, indent=2, default=str),
    )


def write_executive_report(run_dir: Path, final_scan_result: str) -> None:
    path = run_dir / "penetration_test_report.md"
    with path.open("w", encoding="utf-8") as f:
        f.write("# Security Penetration Test Report\n\n")
        f.write(f"**Generated:** {datetime.now(UTC).strftime('%Y-%m-%d %H:%M:%S UTC')}\n\n")
        f.write(f"{final_scan_result}\n")
    logger.info("Saved final penetration test report to: %s", path)


def write_vulnerabilities(
    run_dir: Path,
    vulnerability_reports: list[dict[str, Any]],
    saved_vuln_ids: set[str],
) -> int:
    vuln_dir = run_dir / "vulnerabilities"
    vuln_dir.mkdir(exist_ok=True)

    new_reports = [r for r in vulnerability_reports if r["id"] not in saved_vuln_ids]

    for report in new_reports:
        # Anchor the bundle pointer to this run so the artifact sections render
        # from any working directory (a resume, or the viewer).
        bundle = _bundle_dir(run_dir, report)
        if bundle is not None:
            report["evidence_bundle"] = str(bundle)
        path = _report_path(run_dir, report)
        path.parent.mkdir(parents=True, exist_ok=True)
        if bundle is not None and bundle.is_dir():
            curate_for_submission(bundle)
        internal = render_internal_notes_md(report)
        if internal:
            raw = raw_evidence_dir(path.parent)
            raw.mkdir(parents=True, exist_ok=True)
            atomic_write_text(raw / "internal-notes.md", internal)
        atomic_write_text(path, render_vulnerability_md(report))
        _remove_flat_copy(run_dir, report, path)
        saved_vuln_ids.add(report["id"])

    sorted_reports = sorted(
        vulnerability_reports,
        key=lambda r: (_SEVERITY_ORDER.get(r["severity"], 5), r["timestamp"]),
    )
    csv_path = run_dir / "vulnerabilities.csv"
    csv_buf = io.StringIO()
    fieldnames = ["id", "title", "severity", "timestamp", "file"]
    csv_writer = csv.DictWriter(csv_buf, fieldnames=fieldnames, lineterminator="\r\n")
    csv_writer.writeheader()
    for report in sorted_reports:
        csv_writer.writerow(
            {
                "id": csv_safe(report["id"]),
                "title": csv_safe(report["title"]),
                "severity": csv_safe(report["severity"].upper()),
                "timestamp": csv_safe(report["timestamp"]),
                "file": csv_safe(_report_path(run_dir, report).relative_to(run_dir).as_posix()),
            },
        )
    atomic_write_text(csv_path, csv_buf.getvalue())

    atomic_write_text(
        run_dir / "vulnerabilities.json",
        json.dumps(vulnerability_reports, ensure_ascii=False, indent=2, default=str),
    )

    if new_reports:
        logger.info(
            "Saved %d new vulnerability report(s) to: %s",
            len(new_reports),
            vuln_dir,
        )
    logger.info("Updated vulnerability index: %s", csv_path)
    return len(new_reports)


def _report_path(run_dir: Path, report: dict[str, Any]) -> Path:
    """Where a finding's Markdown lives: inside its own evidence folder.

    The report and its artifacts are one unit — a triager opens
    ``vulnerabilities/vuln-0001/`` and finds the write-up beside the screenshots
    and payloads it cites, with every link a bare filename that cannot go stale.
    A finding with no bundle yet (an older report, or evidence collection
    disabled) still gets a plain ``vulnerabilities/<id>.md`` so the report is
    never lost to a missing folder.

    The location is always derived from ``run_dir`` and the finding id —
    ``vulnerabilities/<id>/<id>.md`` — whether or not the evidence folder exists
    yet. The report used to be written at filing time, *before* the folder was
    created, so it landed flat beside the folder and was never moved.
    """
    finding_id = str(report.get("id") or "")
    if not finding_id:
        return run_dir / VULNERABILITIES_DIRNAME / "unnamed.md"
    return run_dir / VULNERABILITIES_DIRNAME / finding_id / f"{finding_id}.md"


def _remove_flat_copy(run_dir: Path, report: dict[str, Any], written: Path) -> None:
    """Delete a stale ``vulnerabilities/<id>.md`` left by the old layout."""
    finding_id = str(report.get("id") or "")
    flat = run_dir / VULNERABILITIES_DIRNAME / f"{finding_id}.md"
    if finding_id and flat != written and flat.is_file():
        try:
            flat.unlink()
        except OSError:
            logger.debug("could not remove stale report %s", flat, exc_info=True)


def _bundle_dir(run_dir: Path, report: dict[str, Any]) -> Path | None:
    """The finding's bundle directory, anchored inside ``run_dir``.

    Returns ``None`` when the stored path is absent, unreadable, or points
    outside the run — a stale or hostile path must fall back to the derived
    location rather than make a caller resolve a path it cannot trust.
    """
    raw = report.get("evidence_bundle")
    if not isinstance(raw, str) or not raw.strip():
        return None

    candidates: list[Path] = []
    stored = Path(raw)
    if stored.is_absolute():
        candidates.append(stored)
    else:
        # Older runs wrote paths relative to the process that created them.
        candidates.append(_safe_cwd() / stored)
        candidates.append(run_dir / stored)

    run_root = _resolved(run_dir)
    for candidate in candidates:
        resolved = _resolved(candidate)
        if resolved.is_dir() and resolved.is_relative_to(run_root):
            return resolved
    return None


def _resolved(path: Path) -> Path:
    """``path`` as an absolute path, without requiring it to exist."""
    try:
        return path.resolve()
    except OSError:
        return path.absolute()


def _safe_cwd() -> Path:
    """The working directory, or the filesystem root if it is gone."""
    try:
        return Path.cwd()
    except OSError:
        return Path(Path("/").anchor or ".")


def atomic_write_text(path: Path, payload: str) -> None:
    """Write *payload* to *path* via a sibling temp file and an atomic rename.

    ``newline=""`` disables newline translation so *payload* lands byte-for-byte:
    the CSV index carries its own ``\\r\\n`` terminators, which text mode would turn
    into ``\\r\\r\\n`` on Windows.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(
        mode="w",
        encoding="utf-8",
        newline="",
        dir=str(path.parent),
        prefix=f".{path.name}.",
        suffix=".tmp",
        delete=False,
    ) as tmp:
        tmp.write(payload)
        tmp_path = Path(tmp.name)
    _replace_with_retry(tmp_path, path)


def _replace_with_retry(source: Path, target: Path, attempts: int = 8) -> None:
    """``os.replace`` that survives a reader briefly holding ``target`` open.

    On Windows a rename onto a file another process has open (the run viewer
    polling ``run.json``, an antivirus scan, an editor) fails with
    ``PermissionError: [WinError 5]`` — seen 45 times in one live scan, each one
    a lost save. The holder lets go within milliseconds, so back off and retry.
    """
    delay = 0.02
    for attempt in range(attempts):
        try:
            source.replace(target)
        except PermissionError:
            if attempt == attempts - 1:
                with contextlib.suppress(OSError):
                    source.unlink()
                raise
            time.sleep(delay)
            delay = min(delay * 2, 0.5)
        else:
            return


def _capture_order(capture: dict[str, Any]) -> tuple[int, str]:
    step = capture.get("step")
    return (step if isinstance(step, int) else 0, str(capture.get("path", "")))


def _sealed_captures(root: Path) -> list[dict[str, Any]] | None:
    """Read the artifact list sealed into ``finding.json``; ``None`` if absent."""
    manifest = bundle_record_file(root, "finding.json")
    if not manifest.is_file():
        return None
    try:
        body = json.loads(manifest.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        logger.debug("unreadable finding.json at %s", manifest, exc_info=True)
        return None
    bundle = body.get("bundle") if isinstance(body, dict) else None
    raw = bundle.get("captures") if isinstance(bundle, dict) else None
    if not isinstance(raw, list):
        return None
    return [
        entry for entry in raw if isinstance(entry, dict) and isinstance(entry.get("path"), str)
    ]


def _globbed_captures(root: Path) -> list[dict[str, Any]]:
    """Fallback artifact list for a bundle that has no sealed ``finding.json``."""
    captures: list[dict[str, Any]] = []
    for path in sorted(root.iterdir()):
        if not path.is_file() or path.name in {"finding.json", "manifest.json", "timeline.md"}:
            continue
        if path.suffix in {".md", ".json"}:
            kind = "impact"
            if path.suffix == ".md":
                continue
        elif path.suffix == ".png":
            kind = "screenshot"
        elif path.suffix.lower() == ".http":
            kind = "http"
        elif path.suffix.lower() == ".har":
            kind = "har"
        elif "console" in path.stem and path.suffix == ".log":
            kind = "console"
        else:
            kind = "file"
        captures.append({"path": path.name, "kind": kind, "label": path.stem, "step": 0})
    return captures


def _shot_caption(filename: str) -> str:
    """Turn ``02-bob-reads-invoice.png`` into ``Bob reads invoice``."""
    stem = filename.rsplit(".", 1)[0]
    parts = stem.split("-", 1)
    if len(parts) == 2 and parts[0].isdigit():
        stem = parts[1]
    words = stem.replace("_", " ").replace("-", " ").strip()
    return words[:1].upper() + words[1:] if words else filename


def _cvss_vector(report: dict[str, Any]) -> str | None:
    breakdown = report.get("cvss_breakdown")
    keys = (
        ("AV", "attack_vector"),
        ("AC", "attack_complexity"),
        ("PR", "privileges_required"),
        ("UI", "user_interaction"),
        ("S", "scope"),
        ("C", "confidentiality"),
        ("I", "integrity"),
        ("A", "availability"),
    )
    if not isinstance(breakdown, dict) or not all(breakdown.get(k) for _, k in keys):
        return None
    return "CVSS:3.1/" + "/".join(f"{short}:{breakdown[k]}" for short, k in keys)


def _fenced(code: str, language: str = "") -> list[str]:
    fence = safe_fence(code)
    return [f"{fence}{language}", code.rstrip("\n"), fence]


def _step_action(step: dict[str, Any]) -> list[str]:
    """What the triager does (or looks at) for one step."""
    kind = step.get("kind")
    lines: list[str] = []
    if kind in ("http", "exchange") and step.get("request"):
        lines += ["Send the following request:", "", *_fenced(str(step["request"]), "http")]
    elif kind == "command" and step.get("command"):
        lines += ["Run:", "", *_fenced(str(step["command"]), "bash")]
    elif kind in ("browser", "screenshot"):
        if step.get("url"):
            verb = "Open" if kind == "browser" else "In the browser, at"
            lines.append(
                f"{verb} `{step['url']}`" + (" in a browser." if kind == "browser" else ":")
            )
        if kind == "screenshot" and step.get("shows"):
            lines.append(str(step["shows"]))
        if step.get("script"):
            lines += ["", "In the DevTools console of that page, run:", ""]
            lines += _fenced(str(step["script"]), "javascript")
    elif kind == "file" and step.get("path"):
        lines.append(f"The exploit wrote `{step['path']}`.")
    return lines


def _step_lines(step: dict[str, Any]) -> list[str]:
    """One "Steps to Reproduce" entry: action, observed result, cited evidence."""
    heading = f"### {step.get('number')}. {step.get('title') or 'Step'}"
    if step.get("control"):
        heading += " (control)"
    kind = step.get("kind")
    lines = [heading, "", *_step_action(step), ""]
    observed = str(step.get("observed") or "").strip()
    if observed and kind != "screenshot":
        language = "http" if kind in ("http", "exchange") else "text"
        lines += ["**Observed:**", "", *_fenced(observed, language), ""]
    if not step.get("ok"):
        reason = step.get("error") or "the expected output did not appear"
        lines += [f"> Not reproduced when the harness re-ran this step: {reason}.", ""]
    artifacts = [a for a in step.get("artifacts") or [] if isinstance(a, dict) and a.get("file")]
    if artifacts:
        cited = "; ".join(
            f"`{a['file']}` — {a['caption']}" if a.get("caption") else f"`{a['file']}`"
            for a in artifacts
        )
        lines += [f"**Evidence:** {cited}", ""]
    return lines


def _evidence_table(report: dict[str, Any]) -> list[str]:
    """Every file in the finding folder and what it shows — the triager's index."""
    bundle_path = report.get("evidence_bundle")
    root = Path(bundle_path) if isinstance(bundle_path, str) and bundle_path else None
    captures: list[dict[str, Any]] = []
    if root is not None and root.is_dir():
        sealed = _sealed_captures(root)
        # The sealed record is authoritative; a folder is only scanned when an
        # older build left no record at all.
        captures = sealed if sealed is not None else _globbed_captures(root)
        captures = [c for c in captures if (root / str(c.get("path", ""))).is_file()]
    if not captures:
        return []
    captures = sorted(captures, key=_capture_order)
    lines = ["## Evidence Attached", "", "| File | What it shows |", "|---|---|"]
    for capture in captures:
        name = str(capture["path"])
        label = str(capture.get("label") or _shot_caption(name)).replace("|", "\\|")
        lines.append(f"| [`{name}`]({name}) | {label} |")
    lines.append("")
    screenshots = [c for c in captures if c.get("kind") == "screenshot"]
    if screenshots:
        lines += ["### Screenshots", ""]
        for index, shot in enumerate(screenshots, start=1):
            name = str(shot["path"])
            label = str(shot.get("label") or _shot_caption(name))
            lines += [
                f"**Screenshot {index} — {label}**",
                "",
                f"![Screenshot {index} — {label}]({name})",
                "",
            ]
    return lines


def _header_lines(report: dict[str, Any]) -> list[str]:
    severity = str(report.get("severity") or "unknown")
    header: list[tuple[str, Any]] = [("Severity", severity.title())]
    cvss = report.get("cvss")
    vector = _cvss_vector(report)
    if cvss is not None:
        header.append(("CVSS v3.1", f"{cvss} (`{vector}`)" if vector else cvss))
    dep_meta = report.get("dependency_metadata") or {}
    method = report.get("method")
    endpoint = report.get("endpoint")
    header += [
        ("CWE", report.get("cwe")),
        ("CVE", report.get("cve")),
        ("Affected asset", f"`{report['target']}`" if report.get("target") else None),
        (
            "Affected endpoint",
            f"`{(method + ' ') if method else ''}{endpoint}`" if endpoint else None,
        ),
        ("Package", dep_meta.get("package_name")),
        ("Ecosystem", dep_meta.get("package_ecosystem")),
        ("Installed Version", dep_meta.get("installed_version")),
        ("Fixed Version", dep_meta.get("fixed_version")),
        ("Introduced By", dep_meta.get("introduced_by")),
        ("Dependency Chain", dep_meta.get("dependency_path")),
    ]
    advisory_cvss = dep_meta.get("advisory_cvss")
    if advisory_cvss is not None and advisory_cvss != cvss:
        header.append(("Advisory CVSS", advisory_cvss))
    if dep_meta.get("contextual_cvss_vector"):
        header.append(("Contextual CVSS Vector", dep_meta["contextual_cvss_vector"]))
    if report.get("confidence"):
        header.append(("Confidence", str(report["confidence"]).title()))
    if report.get("fix_effort"):
        header.append(("Fix Effort", str(report["fix_effort"]).title()))
    found = str(report.get("timestamp") or "")[:10]
    header.append(
        ("Finding", str(report.get("id", "unknown")) + (f" · tested {found}" if found else ""))
    )
    return [f"**{label}:** {value}  " for label, value in header if value]


def _code_location_lines(locations: list[dict[str, Any]]) -> list[str]:
    lines = ["## Code Analysis", ""]
    for i, loc in enumerate(locations):
        file_ref = loc.get("file", "unknown")
        line_ref = ""
        if loc.get("start_line") is not None:
            if loc.get("end_line") and loc["end_line"] != loc["start_line"]:
                line_ref = f" (lines {loc['start_line']}-{loc['end_line']})"
            else:
                line_ref = f" (line {loc['start_line']})"
        lines.append(f"**Location {i + 1}:** `{file_ref}`{line_ref}")
        if loc.get("label"):
            lines.append(f"  {loc['label']}")
        if loc.get("snippet"):
            snippet = str(loc["snippet"])
            fence = safe_fence(snippet)
            lines.append(f"  {fence}")
            lines.extend(f"  {ln}" for ln in snippet.splitlines())
            lines.append(f"  {fence}")
        if loc.get("fix_before") or loc.get("fix_after"):
            lines.append("\n  **Suggested Fix:**")
            lines.append("```diff")
            if loc.get("fix_before"):
                lines.extend(f"- {ln}" for ln in str(loc["fix_before"]).splitlines())
            if loc.get("fix_after"):
                lines.extend(f"+ {ln}" for ln in str(loc["fix_after"]).splitlines())
            lines.append("```")
        lines.append("")
    return lines


def _bundle_root(report: dict[str, Any]) -> Path | None:
    bundle_path = report.get("evidence_bundle")
    return Path(bundle_path) if isinstance(bundle_path, str) and bundle_path else None


def _submission_steps(report: dict[str, Any]) -> list[dict[str, Any]]:
    """The proving steps a triager should see, with only files that are attached.

    Steps the harness could not reproduce stay out of the submitted report (they
    are listed in the internal notes): a re-run that hit a proxy error page or a
    transient failure is not evidence, and showing it invites rejection. If no
    step reproduced, all are shown so the report is never empty.
    """
    steps = [s for s in report.get("evidence_steps") or [] if isinstance(s, dict)]
    proven = [s for s in steps if s.get("ok")]
    chosen = proven or steps
    root = _bundle_root(report)
    if root is None or not root.is_dir():
        return chosen
    trimmed: list[dict[str, Any]] = []
    for step in chosen:
        artifacts = [
            a
            for a in step.get("artifacts") or []
            if isinstance(a, dict) and a.get("file") and (root / str(a["file"])).is_file()
        ]
        trimmed.append({**step, "artifacts": artifacts})
    return trimmed


_TABLE_ROWS = 5
_TABLE_COLUMNS = 8
_CELL_CHARS = 60


def _impact_samples(report: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    """``(file name, parsed sample)`` for each data sample the finding captured."""
    root = _bundle_root(report)
    if root is None or not root.is_dir():
        return []
    record = bundle_record_file(root, "finding.json")
    try:
        captures = json.loads(record.read_text(encoding="utf-8"))["bundle"]["captures"]
    except (OSError, ValueError, KeyError, TypeError):
        return []
    samples: list[tuple[str, dict[str, Any]]] = []
    for capture in captures:
        if not isinstance(capture, dict) or capture.get("kind") != "impact":
            continue
        name = str(capture.get("path") or "")
        path = root / name if (root / name).is_file() else raw_evidence_dir(root) / name
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if isinstance(data, dict) and isinstance(data.get("records"), list):
            samples.append((name, data))
    return samples


def _cell(value: Any) -> str:
    text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, default=str)
    text = " ".join(str(text).split()).replace("|", "\\|")
    return text if len(text) <= _CELL_CHARS else text[: _CELL_CHARS - 1] + "…"


def _data_exposed_lines(report: dict[str, Any]) -> list[str]:
    """The data the exploit returned, shown as-is: the impact a triager accepts.

    Values are printed exactly as the target returned them (the hunter masks them
    before any public disclosure); the full sample file is attached beside the
    report.
    """
    samples = _impact_samples(report)
    if not samples:
        return []
    lines = ["## Data Exposed", ""]
    for name, sample in samples:
        records = [r for r in sample.get("records") or [] if r is not None]
        note = str(sample.get("_note") or f"Sample of {len(records)} record(s)")
        raw_full = sample.get("_full_data")
        full: dict[str, Any] = raw_full if isinstance(raw_full, dict) else {}
        full_name = str(full.get("file") or "")
        if full_name:
            count = int(full.get("records") or 0)
            lines += [
                f"{note}. The first {min(len(records), _TABLE_ROWS)} are shown below; all "
                f"{count:,} records the exploit returned are in [`{full_name}`]({full_name}).",
                "",
            ]
        else:
            lines += [f"{note}. Sample file: [`{name}`]({name}).", ""]
        sensitive = sample.get("_sensitive_fields")
        if isinstance(sensitive, dict) and sensitive:
            kinds = ", ".join(f"{key} ({value})" for key, value in sensitive.items())
            lines += [f"Sensitive fields present: {kinds}.", ""]
        dicts = [r for r in records if isinstance(r, dict)]
        if dicts and len(dicts) == len(records):
            columns: list[str] = []
            for record in dicts:
                for key in record:
                    if key not in columns:
                        columns.append(str(key))
            columns = columns[:_TABLE_COLUMNS]
            lines.append("| " + " | ".join(_cell(c) for c in columns) + " |")
            lines.append("|" + "---|" * len(columns))
            for record in dicts[:_TABLE_ROWS]:
                lines.append("| " + " | ".join(_cell(record.get(c, "")) for c in columns) + " |")
            lines.append("")
        else:
            shown = json.dumps(records[:_TABLE_ROWS], indent=2, ensure_ascii=False, default=str)
            lines += [*_fenced(shown[:6000], "json"), ""]
    lines += [
        "> The values above are shown exactly as the target returned them, to prove the "
        "exposure. Mask them before any public disclosure.",
        "",
    ]
    return lines


_RUN_POC_FILE = re.compile(r"^poc(?:_(\d+))?\.[A-Za-z]+$")
_POC_SHOW_LIMIT = 20_000


def _run_poc_scripts(
    report: dict[str, Any], steps: list[dict[str, Any]]
) -> list[tuple[str, str, str]]:
    """``(file, command, code)`` for each PoC script a shown step ran, in order."""
    root = _bundle_root(report)
    if root is None or not root.is_dir():
        return []
    found: dict[str, tuple[str, str]] = {}
    for step in steps:
        for artifact in step.get("artifacts") or []:
            name = str(artifact.get("file") or "") if isinstance(artifact, dict) else ""
            if not _RUN_POC_FILE.match(name) or name in found or not (root / name).is_file():
                continue
            try:
                code = (root / name).read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            command = str(step.get("command") or "") if step.get("kind") == "command" else ""
            found[name] = (command, code[:_POC_SHOW_LIMIT])
    return [(name, command, code) for name, (command, code) in found.items()]


def render_vulnerability_md(report: dict[str, Any]) -> str:
    """Render a finding the way hunters submit it, ready to paste.

    Header block, Summary, Steps to Reproduce (each step: the exact request or
    command, the observed result, and the attached file that shows it), Proof
    of Concept, Impact, Remediation, and an index of the attached files. Internal
    material (testing boundary, analyst notes, reviewer verdicts, revision
    history, steps that did not reproduce) goes to ``internal-notes.md`` in the
    raw evidence store, so nothing has to be stripped before submitting.
    """
    lines: list[str] = [f"# {report.get('title', 'Untitled Vulnerability')}", ""]
    lines += [*_header_lines(report), ""]

    def section(title: str, body: Any) -> None:
        if body:
            lines.extend([f"## {title}", "", str(body), ""])

    section("Summary", report.get("description") or "No description provided.")
    steps = _submission_steps(report)
    if steps:
        lines += ["## Steps to Reproduce", ""]
        for number, step in enumerate(steps, start=1):
            lines += _step_lines({**step, "number": number})
    run_scripts = _run_poc_scripts(report, steps)
    if report.get("poc_description") or report.get("poc_script_code") or run_scripts:
        lines += ["## Proof of Concept", ""]
        if report.get("poc_description"):
            lines += [str(report["poc_description"]), ""]
        if run_scripts:
            # The attached files themselves, exactly as the steps ran them; the
            # agent's free-text code is not repeated so the report can never
            # show a script that differs from the attached one.
            for name, command, code in run_scripts:
                where = f" Run it from the folder it is in: `{command}`." if command else ""
                lines += [f"`{name}` (attached) is the script the steps above run.{where}", ""]
                lines += [*_fenced(code, guess_language_name(code) or ""), ""]
        elif report.get("poc_script_code"):
            language, code = parse_fenced_code(str(report["poc_script_code"]))
            fence_lang = language or guess_language_name(code)
            fence = safe_fence(code)
            lines += [f"{fence}{fence_lang}", code, fence, ""]
    section("Evidence", report.get("evidence"))
    lines += _data_exposed_lines(report)
    section("Impact", report.get("impact"))
    section("Technical Analysis", report.get("technical_analysis"))
    if report.get("code_locations"):
        lines += _code_location_lines(report["code_locations"])
    section("Remediation", report.get("remediation_steps"))
    lines += _evidence_table(report)
    text, _ = reconcile_file_refs("\n".join(lines).rstrip() + "\n", report)
    return text


_FILE_REF = re.compile(
    r"(?<![\w/:.-])((?:/[\w.@+-]+)*/?[\w.@+-]*?[\w@+-]\.(?:png|jpe?g|webp|gif|mp4|webm|py|sh|js|"
    r"rb|php|go|html?|svg|csv|json|xlsx?|txt|http|har|pdf|zip|md))(?![\w-])",
    re.IGNORECASE,
)
_FENCE_LINE = re.compile(r"^\s*(`{3,}|~{3,})")
_TECH_NAME = re.compile(r"^[A-Z][A-Za-z0-9]*\.js$")


def _slug_stem(name: str) -> str:
    stem = name.rsplit("/", 1)[-1].rsplit(".", 1)[0]
    return re.sub(r"[^a-z0-9]+", "-", stem.lower()).strip("-")


def reconcile_file_refs(text: str, report: dict[str, Any]) -> tuple[str, list[str]]:
    """Make every file name the report cites match a file in the finding folder.

    Outside code blocks (the PoC file and the observed output are shown as-is),
    a cited name that is not in the folder is resolved, in order: a sandbox path
    of a script a step ran becomes its attached name (``poc.py``); a path whose
    file name is in the folder loses the path; a name whose stem matches an
    attached file under another extension (``x.webp`` stored as ``x.png``, or
    ``shot.png`` stored as ``03-shot.png``) takes that file's real name. Returns
    the fixed text and the citations that still match nothing.
    """
    root = _bundle_root(report)
    if root is None or not root.is_dir():
        return text, []
    present = {path.name for path in root.iterdir() if path.is_file()}
    renamed: dict[str, str] = {}
    for step in report.get("evidence_steps") or []:
        for pair in (step.get("scripts") if isinstance(step, dict) else None) or []:
            if isinstance(pair, list) and len(pair) == 2 and pair[1] in present:
                renamed[str(pair[0])] = str(pair[1])
                renamed.setdefault(str(pair[0]).rsplit("/", 1)[-1], str(pair[1]))
    by_slug: dict[str, str] = {}
    for name in sorted(present):
        by_slug.setdefault(_slug_stem(name), name)
    unresolved: list[str] = []

    def lookup(cited: str) -> str | None:
        base = cited.rsplit("/", 1)[-1]
        if base in present:
            return base
        found = renamed.get(cited) or renamed.get(base)
        if found:
            return found
        slug = _slug_stem(base)
        if slug in by_slug:
            return by_slug[slug]
        near = [n for s, n in by_slug.items() if s.endswith("-" + slug) or s.startswith(slug)]
        return near[0] if len(slug) >= 6 and len(near) == 1 else None

    def resolve(match: re.Match[str]) -> str:
        cited = match.group(1)
        if _TECH_NAME.match(cited):  # "Next.js", "Node.js": a product, not a file
            return cited
        found = lookup(cited)
        if found is None:
            if cited not in unresolved:
                unresolved.append(cited)
            return cited
        return found

    out: list[str] = []
    fence: str | None = None
    for line in text.split("\n"):
        marker = _FENCE_LINE.match(line)
        if marker:
            token = marker.group(1)
            if fence is None:
                fence = token
            elif token.startswith(fence[0]) and len(token) >= len(fence):
                fence = None
            out.append(line)
            continue
        out.append(line if fence is not None else _FILE_REF.sub(resolve, line))
    return "\n".join(out), unresolved


def render_internal_notes_md(report: dict[str, Any]) -> str:
    """The analyst-side material that does not belong in a submission."""
    lines: list[str] = [f"# Internal notes: {report.get('title', 'Untitled Vulnerability')}", ""]
    start = len(lines)
    if report.get("counterevidence") or report.get("assumptions"):
        lines += ["## Testing Boundary", ""]
        if report.get("assumptions"):
            lines += ["### Assumptions", "", str(report["assumptions"]), ""]
        if report.get("counterevidence"):
            lines += ["### Counterevidence", "", str(report["counterevidence"]), ""]
    dep_meta = report.get("dependency_metadata") or {}
    notes: list[tuple[str, Any]] = [
        ("Confidence Rationale", report.get("confidence_rationale")),
        ("What Would Change This Severity", report.get("severity_change_conditions")),
        ("Contextual CVSS", dep_meta.get("contextual_cvss_reasoning")),
        ("Fix Verification", report.get("fix_verification")),
        ("Cold Review", _review_text(report)),
    ]
    if any(value for _, value in notes):
        lines += ["## Analyst Notes", ""]
        for label, value in notes:
            if value:
                lines += [f"### {label}", "", str(value), ""]
    steps = [s for s in report.get("evidence_steps") or [] if isinstance(s, dict)]
    failed = [s for s in steps if not s.get("ok")]
    if failed and any(s.get("ok") for s in steps):
        lines += ["## Steps that did not reproduce (left out of the report)", ""]
        for step in failed:
            lines += _step_lines(step)
    lines.extend(render_update_history(report.get("update_history")))
    if len(lines) == start:
        return ""
    return "\n".join(lines).rstrip() + "\n"


def _review_text(report: dict[str, Any]) -> str:
    """The two independent reviewers' verdicts, for the analyst notes."""
    reviews = report.get("reviews")
    if not isinstance(reviews, list) or not reviews:
        return ""
    lines = [f"Status: **{report.get('review_status', 'unreviewed')}**", ""]
    for review in reviews:
        if not isinstance(review, dict):
            continue
        name = review.get("reviewer", "reviewer")
        if review.get("error"):
            lines.append(f"- {name}: could not run ({review['error']})")
            continue
        lines.append(
            f"- {name}: {review.get('verdict')} (severity {review.get('severity') or 'n/a'})"
        )
        lines += [f"  - {reason}" for reason in review.get("reasons") or []]
        lines += [f"  - missing: {item}" for item in review.get("missing") or []]
    return "\n".join(lines)


def render_update_history(history: Any) -> list[str]:
    """Render the audit trail of every revision a report has received."""
    if not isinstance(history, list):
        return []
    entries: list[dict[str, Any]] = [
        cast("dict[str, Any]", e) for e in history if isinstance(e, dict)
    ]
    if not entries:
        return []

    lines = ["## Update History\n"]
    for entry in entries:
        author = str(entry.get("agent_name") or entry.get("agent_id") or "an agent")
        raw_fields = entry.get("fields")
        fields: list[Any] = raw_fields if isinstance(raw_fields, list) else []
        changed = ", ".join(str(field) for field in fields)
        timestamp = str(entry.get("timestamp") or "unknown")
        lines.append(f"**{timestamp}** — {author} updated: {changed}")
        raw_dropped = entry.get("dropped_fields")
        if isinstance(raw_dropped, list) and raw_dropped:
            dropped = ", ".join(str(field) for field in raw_dropped)
            lines.append(f"  Dropped as superseded: {dropped}")
        for key, label in (
            ("previous_severity", "severity"),
            ("previous_cvss", "CVSS"),
            ("previous_confidence", "confidence"),
        ):
            if entry.get(key) is not None:
                lines.append(f"  Previous {label}: {entry[key]}")
        if entry.get("reason"):
            lines.append(f"  Reason: {entry['reason']}")
        lines.append("")
    return lines
