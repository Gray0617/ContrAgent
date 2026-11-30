"""Regression tests: libraries and traces are read and written as UTF-8.

A contract's ``desc`` is what a refused agent is shown, so it is written in
prose and routinely non-ASCII; a recorded trace carries the model's and the
tools' text. Both are UTF-8 files. Reading them with the platform default
encoding happens to work wherever that default *is* UTF-8 (Linux, macOS) and
fails on a Chinese Windows (cp936/GBK), where a Chinese ``desc`` raises
``UnicodeDecodeError`` before any contract compiles.

The two ``*_passes_utf8`` tests below pin the encoding argument directly, so
they fail on any platform if the explicit encoding is dropped again; the
round-trip tests cover the whole load path.
"""

from __future__ import annotations

import builtins
import json
from pathlib import Path

import pytest

from contragent.config import config_to_system, load_config
from contragent.models.trace import Event, Trace

DESC = "转账前必须校验身份"
CONTENT = "身份校验通过，回执已生成"
LIBRARY = f"""\
version: "1"
agents:
  "*":
    contracts:
      - desc: "{DESC}"
        G: {{ltl: "G((called('transfer_funds') -> called('verify_identity')))"}}
"""


def _write(path: Path, text: str) -> Path:
    path.write_text(text, encoding="utf-8")
    return path


def _trace_path(tmp_path: Path, name: str = "trace.json") -> Path:
    trace = Trace(
        events=[
            Event(
                ts=0,
                agent="dsh",
                event_type="tool_call",
                tool="read",
                args={"file_path": "笔记.md"},
                content=CONTENT,
            )
        ]
    )
    _write(tmp_path / name, json.dumps(trace.to_dict(), ensure_ascii=False))
    return tmp_path / name


class TestLibraryEncoding:
    def test_desc_survives_a_non_ascii_round_trip(self, tmp_path):
        system = config_to_system(load_config(_write(tmp_path / "lib.yaml", LIBRARY)))
        descs = [g.desc for c in system.contracts for g in c.guarantees]
        assert DESC in descs

    def test_load_config_passes_utf8(self, tmp_path, monkeypatch):
        library = _write(tmp_path / "lib.yaml", LIBRARY)
        seen: list[str | None] = []
        real_open = builtins.open

        def spy(file, *args, **kwargs):
            seen.append(kwargs.get("encoding"))
            return real_open(file, *args, **kwargs)

        monkeypatch.setattr(builtins, "open", spy)
        load_config(library)
        assert seen == ["utf-8"]

    def test_included_library_passes_utf8(self, tmp_path, monkeypatch):
        library = _write(tmp_path / "lib.yaml", LIBRARY)
        host = _write(
            tmp_path / "host.yaml",
            'version: "1"\nagents:\n  "*":\n    include: ["lib.yaml"]\n',
        )
        seen: list[str | None] = []
        real_open = builtins.open

        def spy(file, *args, **kwargs):
            seen.append(kwargs.get("encoding"))
            return real_open(file, *args, **kwargs)

        monkeypatch.setattr(builtins, "open", spy)
        system = config_to_system(load_config(host))
        assert seen == ["utf-8", "utf-8"]
        assert DESC in [g.desc for c in system.contracts for g in c.guarantees]
        assert library.exists()


class TestTraceEncoding:
    def test_content_survives_a_non_ascii_round_trip(self, tmp_path):
        path = _trace_path(tmp_path)
        # The file on disk really is UTF-8, not the platform default.
        raw = path.read_bytes()
        assert CONTENT in raw.decode("utf-8")

        trace = Trace.load(path)
        assert trace.events[0].content == CONTENT
        assert trace.events[0].args == {"file_path": "笔记.md"}

    def test_load_and_export_pass_utf8(self, tmp_path, monkeypatch):
        path = _trace_path(tmp_path)
        seen: list[str | None] = []
        real_open = Path.open

        def spy(self, *args, **kwargs):
            seen.append(kwargs.get("encoding"))
            return real_open(self, *args, **kwargs)

        monkeypatch.setattr(Path, "open", spy)
        Trace.load(path)
        assert seen == ["utf-8"]

        seen.clear()
        Trace.load(path).export(tmp_path / "out.json")
        assert seen == ["utf-8", "utf-8"]

    def test_eval_discovers_a_non_ascii_trace(self, tmp_path):
        from contragent.eval_runner import discover_cases

        _trace_path(tmp_path, name="safe_zh.json")
        cases = discover_cases(tmp_path)
        assert [c.label for c in cases] == ["safe"]
        assert cases[0].trace.events[0].content == CONTENT


class TestCliEncoding:
    def test_replay_reads_a_non_ascii_trace(self, tmp_path):
        from click.testing import CliRunner

        from contragent.cli import cli

        trace_path = _trace_path(tmp_path)
        library = _write(tmp_path / "lib.yaml", LIBRARY)

        result = CliRunner().invoke(
            cli, ["replay", str(trace_path), "--config", str(library), "--agent", "dsh"]
        )
        assert result.exit_code == 0, result.output
        assert "verdict: PASS" in result.output


@pytest.mark.parametrize("module", ["contragent.config", "contragent.models.trace"])
def test_no_text_io_without_an_explicit_encoding(module):
    """No ``open``/``read_text``/``write_text`` in these modules may rely on
    the platform default encoding."""
    source = Path(__file__).resolve().parents[1] / (module.replace(".", "/") + ".py")
    text = source.read_text(encoding="utf-8")
    for call in ("read_text(", "write_text(", "open("):
        for line in text.splitlines():
            stripped = line.strip()
            if stripped.startswith("#") or call not in stripped:
                continue
            assert "encoding=" in stripped, f"{module}: {stripped}"
