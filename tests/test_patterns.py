"""New in this release: GitLab, AWS secret, generic assignments, headers, URL credentials.

All fake secrets are assembled at runtime so secret scanners do not flag this file.
"""
import json

import pytest

from keyscrub import Scrubber

SC = Scrubber()
A = "A1b2C3d4E5f6G7h8I9j0"
GL_BODY = "abcdEFGH1234" + "wxyz5678_-QR"          # 24 chars
AWS_SECRET = "".join(["wJalr", "XUtnFEMI", "/K7MDENG/", "bPxRfiCY", "EXAMPLEKEY"])  # the 40-char example from the AWS docs
AWS_ID = "AK" + "IA" + "IOSFODNN7EXAMPLE"
PW = "hunter2" + "hunter2"


def kinds(text, scrubber=SC):
    return [h.kind for h in scrubber.find(text)]


# ---- GitLab ---------------------------------------------------------------
@pytest.mark.parametrize("prefix", ["glp" + "at-", "gl" + "rt-", "gl" + "dt-", "glp" + "tt-", "glc" + "bt-"])
def test_gitlab_tokens(prefix):
    key = prefix + GL_BODY
    out = SC.text(f"clone with {key} now")
    assert key not in out and kinds(key) == ["gitlab"]
    assert out.startswith("clone with [REDACTED:gitlab:") and out.endswith("] now")


def test_gitlab_routable_suffix_and_runner():
    key = "glp" + "at-" + GL_BODY + ".01.abcdefgh"
    assert SC.text("t " + key + " end").endswith("] end")
    assert ".01" not in SC.text(key)
    assert kinds("gl" + "rt-t1_" + GL_BODY) == ["gitlab"]


def test_gitlab_negatives():
    for t in ["glpat-short", "the glpat- prefix is documented", "glrt-", "gl-pat-" + GL_BODY]:
        assert SC.text(t) == t, t


# ---- AWS secret access key ------------------------------------------------
@pytest.mark.parametrize("fmt", [
    "aws_secret_access_key={s}",
    "AWS_SECRET_ACCESS_KEY={s}",
    "aws_secret_access_key = \"{s}\"",
    "export AWS_SECRET_ACCESS_KEY='{s}'",
    "{{\"SecretAccessKey\": \"{s}\"}}",
    "AWS_SECRET_KEY: {s}",
])
def test_aws_secret_contextual(fmt):
    text = fmt.format(s=AWS_SECRET)
    out = SC.text(text)
    assert AWS_SECRET not in out and "[REDACTED:aws-secret-key:" in out
    assert out.count("[REDACTED") == 1


def test_aws_secret_paired_with_access_key_id():
    out = SC.text(f"creds: {AWS_ID},{AWS_SECRET} (prod)")
    assert AWS_ID not in out and AWS_SECRET not in out
    assert sorted(kinds(f"{AWS_ID} {AWS_SECRET}")) == ["aws-access-key", "aws-secret-key"]
    assert SC.text(f'["{AWS_ID}", "{AWS_SECRET}"]').count("[REDACTED") == 2


def test_aws_secret_negatives():
    sha = "3f2a1b9c0d4e5f60718293a4b5c6d7e8f9a0b1c2"
    for t in [f"commit {sha}", "aws_secret_access_key=xxxxxxxxxx", "aws_secret_access_key=<your-secret>",
              "export AWS_SECRET_ACCESS_KEY=$AWS_SECRET"]:
        assert SC.text(t) == t, t
    # a bare 40-char string with no name next to it is deliberately NOT matched (too many false positives)
    assert SC.text(f"random {AWS_SECRET}") == f"random {AWS_SECRET}"


# ---- generic sensitive assignments --------------------------------------
@pytest.mark.parametrize("text", [
    "api_key=" + PW,
    "apikey: " + PW,
    "API-KEY = " + PW,
    "password=" + PW,
    'password: "' + PW + '"',
    "passwd=" + PW,
    "secret=" + PW,
    "client_secret: " + PW,
    "access_token=" + PW,
    "auth_token=" + PW,
    "OPENAI_API_KEY=" + PW,
    "db.password = '" + PW + "'",
    json.dumps({"password": PW}),
    json.dumps(json.dumps({"api_key": PW})),   # JSON inside a JSON string (backslash-escaped quotes)
    "{'secret': '" + PW + "'}",
    "https://api.example.com/v1?api_key=" + PW + "&q=hello",
])
def test_generic_assignments_redact_only_the_value(text):
    out = SC.text(text)
    assert PW not in out and ("[REDACTED:sensitive-assignment:" in out or "[REDACTED:api-key-header:" in out), out
    name = text.split(PW)[0]
    assert out.startswith(name), (out, name)  # the name is still readable
    tail = text.split(PW, 1)[1]
    assert out.endswith(tail)


def test_generic_assignment_keeps_the_rest_of_the_line_and_valid_json():
    out = SC.text(json.dumps({"user": "bob", "password": PW, "n": 3}))
    d = json.loads(out)
    assert d["user"] == "bob" and d["n"] == 3 and d["password"].startswith("[REDACTED:")


def test_provider_prefix_wins_inside_assignment():
    key = "sk-" + "ant-api03-" + A * 3
    hits = SC.find("api_key=" + key)
    assert [h.kind for h in hits] == ["anthropic"]
    assert SC.text("api_key=" + key).startswith("api_key=[REDACTED:anthropic:")


@pytest.mark.parametrize("text", [
    "password: str = None",
    "the password is required",
    "set the secret to something safe",
    "password=",
    "password=short",               # < 8 chars
    "api_key=your_api_key_here",
    "api_key=YOUR_API_KEY",
    "api_key=<your key>",
    "password=${DB_PASSWORD}",
    "password=$DB_PASSWORD",
    "secret=%s",
    "password={{ vault_password }}",
    "password=********",
    "password=xxxxxxxxxx",
    "password=changeme123",
    "api_key=os.environ.get(",
    "password=settings.db_password",
    "secret=get_secret_from_vault",
    "auth_token=MY_AUTH_TOKEN_ENV",
    "password=request.form[",
    "password_hash=abcdef",
    "apiKeyLength=32",
    "gen_ai.usage.input_tokens=12345678",
    "tokens=1234567890",
    "secret santa: bring a gift",
    "[REDACTED:sensitive-assignment:deadbeef]",
    "password=[REDACTED:openai:1a2b3c4d]",
])
def test_generic_assignment_negatives(text):
    assert SC.text(text) == text, SC.text(text)


# ---- headers ----------------------------------------------------------------
def test_authorization_headers():
    tok = "tok_" + A + "xyz"
    for t in [f"Authorization: Bearer {tok}", f"authorization: bearer {tok}", "Authorization: Basic dXNlcjpwYXNzd29yZA==",
              f"Authorization: Token {tok}", f"Authorization={tok}",
              json.dumps({"Authorization": f"Bearer {tok}"}), "{'authorization': 'Bearer " + tok + "'}"]:
        out = SC.text(t)
        assert tok not in out and "dXNlcjpwYXNzd29yZA" not in out, t
        assert "[REDACTED:" in out
        assert out.lower().startswith(t.lower()[: t.lower().index("uthorization")]), out
    assert SC.text(f"Authorization: Bearer {tok}").startswith("Authorization: Bearer [REDACTED:")


def test_short_bearer_still_caught_by_header_rule_but_placeholders_are_not():
    assert "abc12345678" not in SC.text("Authorization: Bearer abc12345678")
    for t in ["Authorization: Bearer <token>", "Authorization: Bearer $TOKEN", "Authorization: Bearer ${TOKEN}",
              "Authorization: Bearer", "Authorization header missing", "Authorization: none"]:
        assert SC.text(t) == t, t


def test_api_key_headers():
    for name in ["x-api-key", "X-API-Key", "api-key", "x-goog-api-key", "xi-api-key", "x-auth-token"]:
        out = SC.text(f"{name}: {PW}")
        assert PW not in out and out.startswith(f"{name}: [REDACTED:api-key-header:"), out
    assert SC.text("x-api-key: ") == "x-api-key: "
    assert SC.text("x-api-key: <key>") == "x-api-key: <key>"
    assert SC.text('{"x-api-key": "' + PW + '"}').count("[REDACTED") == 1


# ---- URL credentials -----------------------------------------------------------
@pytest.mark.parametrize("url", [
    "postgres://app:S3cr3tP4ss@db.internal:5432/prod",
    "https://user:" + PW + "@example.com/path?q=1",
    "redis://:S3cr3tP4ss@cache:6379/0",
    "mongodb+srv://admin:S3cr3tP4ss@cluster0.mongodb.net/db",
    "ftp://u:S3cr3tP4ss@ftp.example.com",
    "amqp://guest:S3cr3tP4ss@rabbit/%2f",
])
def test_url_credentials_only_password_removed(url):
    out = SC.text("conn " + url + " done")
    secret = url.split("://")[1].split("@")[0].split(":", 1)[1]
    assert secret not in out and "[REDACTED:url-credentials:" in out
    host_and_path = url.split("@", 1)[1]
    assert "@" + host_and_path + " done" in out  # host, port, path, query preserved
    scheme_user = url.split("@")[0].rsplit(secret, 1)[0]
    assert ("conn " + scheme_user) in out        # scheme and username preserved


def test_url_password_with_at_sign_and_literal_password_word():
    out = SC.text("https://bob:p@ss" + "word1@host.example/x")
    assert "p@ss" not in out and out.endswith("@host.example/x")
    assert "password" not in SC.text("scheme://user:password@host/p")


@pytest.mark.parametrize("text", [
    "https://example.com/path",
    "http://localhost:8080/api/v1",
    "http://localhost:3000?email=a@b.com",
    "ssh://git@github.com/ysskrishna/keyscrub.git",
    "ssh://git@github.com:22/repo",
    "mailto:someone@example.com",
    "git@github.com:ysskrishna/keyscrub.git",
    "https://example.com/@user",
    "postgres://app:${DB_PASS}@db/prod",
    "postgres://app:<password>@db/prod",
    "see https://user:[REDACTED:url-credentials:deadbeef]@host/",
])
def test_url_credentials_negatives(text):
    assert SC.text(text) == text, SC.text(text)


# ---- dict keys -------------------------------------------------------------------
def test_secret_named_dict_keys_are_redacted_even_without_a_pattern_match():
    d = {"password": PW, "db.password": PW, "api_key": PW, "Authorization": "Bearer " + PW, "user": "bob",
         "note": "password", "token_count": "12345678", "secret": "changeme", "n": 1}
    out = SC.value(d)
    for k in ("password", "db.password", "api_key", "Authorization"):
        assert PW not in out[k] and out[k].startswith("[REDACTED:sensitive-field:"), k
    assert out["user"] == "bob" and out["note"] == "password" and out["token_count"] == "12345678"
    assert out["secret"] == "changeme" and out["n"] == 1
    assert d["password"] == PW  # input untouched
    assert Scrubber(scrub_keys=False).value({"password": PW})["password"] == PW


# ---- consistency -------------------------------------------------------------------
def test_same_secret_same_fingerprint_across_contexts():
    import re
    fp = lambda s: re.search(r"\[REDACTED:[a-z\-]+:([0-9a-f]{8})\]", s).group(1)
    a = SC.text("password=" + PW)
    b = SC.text("https://u:" + PW + "@h/")
    c = SC.value({"password": PW})["password"]
    assert fp(a) == fp(b) == fp(c)


def test_cli_scan_reports_new_kinds_without_printing_values(tmp_path, capsys):
    from keyscrub.cli import main
    f = tmp_path / "t.log"
    f.write_text(f"password={PW}\nconn postgres://a:S3cr3tP4ss@h/db\nAuthorization: Bearer {PW}xyz\n")
    assert main(["scan", "--json", str(f)]) == 1
    data = json.loads(capsys.readouterr().out)
    assert data["total"] == 3 and set(data["by_kind"]) == {"sensitive-assignment", "url-credentials", "authorization-header"}
    assert PW not in json.dumps(data) and "S3cr3tP4ss" not in json.dumps(data)
