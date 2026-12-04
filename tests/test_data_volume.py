"""The shared recon volume: mount spec, scripts and notes."""

from __future__ import annotations

from typing import Any

import pytest

from baz.runtime import data_volume


def test_volume_mount_and_switch(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("BAZ_DATA_VOLUME", raising=False)
    assert data_volume.volume_mount() == {
        "source": "baz-data",
        "target": "/baz-data",
        "type": "volume",
        "read_only": False,
    }
    monkeypatch.setenv("BAZ_DATA_VOLUME", "off")
    assert data_volume.volume_mount() is None


def test_scripts_quote_and_scope_names() -> None:
    script = data_volume.link_script("run a;rm -rf /", "hackerone-x", 30)
    assert "rm -rf /'" not in script
    assert "/baz-data/runs/run-a-rm--rf/recon" in script
    assert "-mtime +30" in script
    assert "ln -sfn" in script
    for folder in ("recon", "pocs", "zeroday", "apps", "extra"):
        assert f"/baz-data/runs/run-a-rm--rf/{folder}" in script
    assert "cp -an" in script
    assert "SUMMARY.md" in data_volume.save_script("r", "k")


def test_extras_skip_linked_folders_program_and_mounts() -> None:
    script = data_volume.extras_script("run")
    assert "recon|pocs|zeroday|apps|known|program) continue" in script
    assert "mountpoint -q" in script
    assert '[ -L "$p" ] && continue' in script
    assert "/baz-data/runs/run/extra" in script


def test_link_output_becomes_a_task_note() -> None:
    state = data_volume.parse_link_output(
        "RESUMED demo.com half.com\nEXTRA 3\nKNOWN demo.com 2026-12-03\nnoise\n"
    )
    assert state == {
        "resumed": ["demo.com", "half.com"],
        "known": {"demo.com": "2026-12-03"},
        "extra": 3,
    }
    note = data_volume.task_note(state)
    assert "RESUMED RECON" in note and "demo.com, half.com" in note
    assert "RESUMED WORKSPACE" in note
    assert "PREVIOUS RECON" in note and "demo.com (2026-12-03)" in note
    assert data_volume.task_note({"resumed": [], "known": {}, "extra": 0}) == ""


class _Result:
    def __init__(self, out: str, code: int = 0) -> None:
        self.stdout = out.encode()
        self.stderr = b"boom"
        self.exit_code = code


class _Session:
    def __init__(self, outputs: list[_Result]) -> None:
        self.outputs = outputs
        self.scripts: list[str] = []

    async def exec(self, script: str, **_: Any) -> _Result:
        self.scripts.append(script)
        return self.outputs.pop(0)


@pytest.mark.asyncio
async def test_link_and_finish_run(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("BAZ_DATA_VOLUME", raising=False)
    session = _Session([_Result("RESUMED a.com\n")])
    assert await data_volume.link_run(session, "run", "key") == {
        "resumed": ["a.com"],
        "known": {},
        "extra": 0,
    }

    failing = _Session([_Result("", 1)])
    assert await data_volume.link_run(failing, "run", "key") == {}

    # finish_run keeps loose files first, then saves finished recon.
    session = _Session([_Result("EXTRA_SAVED 2\n"), _Result("SAVED a.com\nSAVED b.com\n")])
    assert await data_volume.finish_run(session, "run", "key") == ["a.com", "b.com"]
    assert "/workspace/*" in session.scripts[0]
    failing = _Session([_Result("", 1), _Result("", 1)])
    assert await data_volume.finish_run(failing, "run", "key") == []

    monkeypatch.setenv("BAZ_DATA_VOLUME", "off")
    assert await data_volume.link_run(_Session([]), "run", "key") == {}
