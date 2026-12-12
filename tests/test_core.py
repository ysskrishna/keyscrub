import json
import logging

from keyscrub import Scrubber

# Fake keys are assembled at runtime so no secret scanner flags this file.
A = "A1b2C3d4E5f6G7h8I9j0"
FAKE = {
    "anthropic": "sk-" + "ant-api03-" + A * 3,
    "openai": "sk-" + "proj-" + A * 3,
    "openai-legacy": "sk-" + A + "K1l2M3n4O5p6",
    "google-api": "AI" + "za" + "SyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5pQr",
    "github": "gh" + "p_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8",
    "aws-access-key": "AK" + "IA" + "ABCDEFGHIJKLMNOP",
    "slack": "xo" + "xb-" + "1234567890-abcdefghij",
    "huggingface": "hf" + "_" + A + "abcdefghij",
    "groq": "gs" + "k_" + A * 2 + "abcd",
    "stripe": "sk" + "_live_" + A + "abcd",
    "npm": "np" + "m_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8",
}


def test_each_provider_detected():
    sc = Scrubber()
    for name, key in FAKE.items():
        out, hits = sc.scrub_text(f"my key is {key} ok")
        assert key not in out, name
        assert len(hits) == 1, (name, hits)
        assert out.startswith("my key is [REDACTED:") and out.endswith("] ok")
    assert Scrubber().find(FAKE["anthropic"])[0].kind == "anthropic"
    assert Scrubber().find(FAKE["openai"])[0].kind == "openai"


def test_prose_and_ids_not_matched():
    sc = Scrubber()
    for t in ["the sky is blue", "sk-short", "task-based approach: ask-me-anything-about-this-thing",
              "commit 3f2a1b9c0d4e5f60718293a4b5c6d7e8f9a0b1c2", "uuid 123e4567-e89b-12d3-a456-426614174000",
              "skill-set-for-the-year-two-thousand-and-twenty-six-and-beyond"]:
        assert sc.scrub_text(t)[0] == t, t


def test_fingerprint_stable_and_optional():
    k = FAKE["anthropic"]
    a = Scrubber().text("x " + k)
    b = Scrubber().text("y " + k + " z")
    assert a.split()[1] == b.split()[1]
    assert Scrubber(fingerprint=False).text(k) == "[REDACTED:anthropic]"
    assert k not in a


def test_two_keys_and_json_embedded():
    sc = Scrubber()
    payload = json.dumps({"messages": [{"role": "user", "content": f"use {FAKE['openai']} and {FAKE['github']}"}]})
    out = sc.text(payload)
    assert FAKE["openai"] not in out and FAKE["github"] not in out
    json.loads(out)  # still valid JSON


def test_private_key_block_and_bearer_and_jwt():
    sc = Scrubber()
    dashes, label = "-" * 5, "RSA " + "PRIVATE" + " KEY"
    pem = f"{dashes}BEGIN {label}{dashes}\nMIIabc\ndef\n{dashes}END {label}{dashes}"
    assert "MIIabc" not in sc.text("k:\n" + pem + "\nend")
    assert "abcdefghijklmnopqrstuvwxyz0123" not in sc.text("Authorization: Bearer abcdefghijklmnopqrstuvwxyz0123456789")
    jwt = ".".join(["eyJ" + "hbGciOiJIUzI1NiJ9", "eyJ" + "zdWIiOiIxMjM0NTY3ODkwIn0", "abcdefgh" + "ijklmnop"])
    assert jwt not in sc.text("t=" + jwt)


def test_nested_value_identity_when_clean():
    sc = Scrubber()
    clean = {"a": ["x", {"b": "y"}], "n": 3}
    assert sc.value(clean) is clean
    dirty = {"a": ["x", {"b": FAKE["groq"]}], "t": (FAKE["slack"],)}
    out = sc.value(dirty)
    assert FAKE["groq"] not in json.dumps(out) and FAKE["slack"] not in json.dumps(out)
    assert isinstance(out["t"], tuple)
    assert dirty["a"][1]["b"] == FAKE["groq"]  # input not mutated


def test_extra_pattern():
    import re
    from keyscrub import Pattern
    sc = Scrubber(extra=[Pattern("internal", re.compile(r"acme_[0-9a-f]{16}"))])
    assert sc.text("t acme_0123456789abcdef") .startswith("t [REDACTED:internal:")


def test_logging_filter(caplog):
    from keyscrub.logs import ScrubbingFilter
    log = logging.getLogger("ks-test")
    log.setLevel(logging.INFO)
    h = logging.Handler()
    seen = []
    h.emit = lambda r: seen.append(r.getMessage())
    h.addFilter(ScrubbingFilter())
    log.addHandler(h)
    log.info("calling with %s", FAKE["openai"])
    log.info("key=" + FAKE["anthropic"])
    assert all("sk-" not in m for m in seen) and len(seen) == 2
