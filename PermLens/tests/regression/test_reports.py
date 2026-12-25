import ast
import io
import json
import stat
from pathlib import Path
from types import SimpleNamespace

import pytest

from permlens import cli, reporting
from permlens.models import Decision, Identity, Issue, Node, State


def test_parse_all():
    for file in Path("src/permlens").glob("*.py"):
        ast.parse(file.read_text(encoding="utf8"))


@pytest.mark.parametrize("args", [
    ["scan"], ["scan", "--path", "abc"], ["scan", "--path", "/x", "--max-depth", "2"],
    ["scan", "--path", "/a", "--deadline", "nan"],
    ["scan", "--path", "/a", "--max-objects", "0"],
])
def test_invalid(args):
    with pytest.raises(SystemExit) as exc:
        cli.main(args)
    assert exc.value.code == 2


@pytest.fixture
def report(monkeypatch):
    actor = Identity(11, 11, 20, 20)
    st = SimpleNamespace(st_uid=10, st_gid=20, st_mode=stat.S_IFREG | 0o040,
                         st_dev=2, st_ino=4, st_nlink=2, st_size=0,
                         st_atime_ns=0, st_mtime_ns=1, st_ctime_ns=2)
    node = Node("/lab/a\n\033\udcff", 0, "regular_file", st, 2, 3, "a", None)
    monkeypatch.setattr(reporting, "resolve", lambda *args: None)
    unknown = Decision(State.UNKNOWN, "none", (), "not available")
    monkeypatch.setattr(reporting, "observe", lambda *args: dict.fromkeys(
        ["read", "write", "execute"], unknown
    ))
    return list(reporting.records([node, Issue("/x", 1, "filesystem", "gone", 2)], actor, False))


@pytest.mark.parametrize("fmt", ["json", "ndjson", "text"])
def test_contract(report, fmt):
    output = io.StringIO()
    assert reporting.emit({"command": "inspect"}, report, fmt, True, out=output) == 1
    text = output.getvalue()
    assert "\033" not in text
    if fmt == "text":
        assert "read: unknown" in text and "0040" in text and "class=group" in text
        return
    if fmt == "json":
        obj = json.loads(text)
        row, issue = obj["records"]
        summary = obj["summary"]
    else:
        header, row, issue, summary = map(json.loads, text.splitlines())
        assert header["record"] == "header"
    assert summary["errors"] == 1 and issue["errno"] == 2
    assert row["octal"] == "0040" and row["symbolic"] == "----r-----"
    assert row["basic_class"] == "group" and row["basic"]["read"] is True
    assert row["uid"] != 11 and row["owner"] is None
    assert row["access"]["read"]["state"] == "unknown"
    assert row["operations"]["modify_contents"]["state"] == "unknown"
    assert row["path"].endswith("\udcff")
    assert set(row["access"]["execute"]) == {"state", "method", "reason", "limitations", "evidence"}


def test_interrupt():
    def interrupted():
        yield {"record": "user"}
        raise KeyboardInterrupt

    out = io.StringIO()
    assert reporting.emit({"command": "users"}, interrupted(), "json", out=out) == 130
    assert json.loads(out.getvalue())["summary"]["interrupted"]


def test_doctor(capsys):
    assert cli.main(["doctor", "--format", "json"]) == 0
    assert json.loads(capsys.readouterr().out)["schema_version"] == "1.0"


@pytest.mark.parametrize("fmt", ["text", "json", "ndjson"])
def test_terminal_colors(report, monkeypatch, fmt):
    class TTY(io.StringIO):
        def isatty(self):
            return True

    monkeypatch.delenv("NO_COLOR", raising=False)
    monkeypatch.setenv("TERM", "xterm-256color")
    for enabled in (True, False):
        out = TTY()
        reporting.emit({"command": "scan"}, report, fmt, color=enabled, out=out)
        text = out.getvalue()
        assert ("\033[" in text) == (enabled and fmt == "text")
        if fmt == "text":
            assert "BASIC" in text and "SUMMARY" in text
            assert "schema_version" not in text and "OPERATIONS" not in text
            assert "\\x1b" in text
        elif fmt == "json":
            assert json.loads(text)["summary"]["objects"] == 1
        else:
            assert len([json.loads(line) for line in text.splitlines()]) == 4
    for output in (io.StringIO(), TTY()):
        if output.isatty():
            monkeypatch.setenv("NO_COLOR", "1")
        reporting.emit({"command": "scan"}, report, fmt, color=True, out=output)
        assert "\033[" not in output.getvalue()
