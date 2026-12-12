import json

from keyscrub.cli import main

KEY = "sk-" + "ant-api03-" + "A1b2C3d4E5f6G7h8I9j0" * 3


def test_scan_finds_and_never_prints_key(tmp_path, capsys):
    d = tmp_path / "traces"
    d.mkdir()
    (d / "a.jsonl").write_text(json.dumps({"p": "ok"}) + "\n" + json.dumps({"p": f"key {KEY}"}) + "\n")
    (d / "bin.dat").write_bytes(b"\x00\x01" + KEY.encode())
    assert main(["scan", str(d)]) == 1
    out = capsys.readouterr().out
    assert KEY not in out and "a.jsonl:2: anthropic" in out and "1 credential(s)" in out


def test_scan_clean_exit_zero_json(tmp_path, capsys):
    f = tmp_path / "c.txt"
    f.write_text("nothing here")
    assert main(["scan", "--json", str(f)]) == 0
    assert json.loads(capsys.readouterr().out)["total"] == 0


def test_redact_roundtrip(tmp_path, capsys):
    f, o = tmp_path / "in.txt", tmp_path / "out.txt"
    f.write_text(f"a {KEY} b")
    assert main(["redact", str(f), "-o", str(o)]) == 0
    assert KEY not in o.read_text() and o.read_text().startswith("a [REDACTED:anthropic:")
    assert main(["scan", str(o)]) == 0
