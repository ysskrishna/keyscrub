# AGENTS.md

## Scope

keyscrub removes API keys, tokens and passwords from text, Python objects, OpenTelemetry spans and `logging` records before they are stored. It is a library plus a small CLI. It does not detect PII (emails, phone numbers), does not call any network service, and has no required runtime dependencies. Keep it that way: OpenTelemetry stays an optional extra (`keyscrub[otel]`).

## Architecture

- `keyscrub/patterns.py`: the detection rules. Each `Pattern` has a kind, a compiled regex, an optional capture group (contextual rules redact only the value, not the name) and an optional `check` that rejects placeholders and code-like values (`looks_real`).
- `keyscrub/core.py`: `Scrubber` runs every pattern in order (a later match that overlaps an earlier one is skipped) and replaces each secret with `[REDACTED:<kind>:<fingerprint>]`. The fingerprint is the first 8 hex characters of the secret's SHA-256, so the same secret always gets the same marker. It also walks nested dicts and lists and redacts values under secret-named keys.
- `keyscrub/otel.py`: `ScrubbingSpanExporter` wraps another `SpanExporter`. For each span it builds a new `ReadableSpan` from public SDK classes when anything needs scrubbing, and passes the original object through otherwise. Never write to private SDK span fields.
- `keyscrub/logs.py`: `ScrubbingFilter` (scrubs a copy of the record on Python 3.12+, in place before that) and `ScrubbingFormatter` (scrubs the formatted string). Both fail closed: if scrubbing raises, the message is withheld.
- `keyscrub/cli.py`: `keyscrub scan` and `keyscrub redact`. `scan` must never print the secret itself.

## Checks

```bash
uv sync --locked --dev
uv run pytest -W error
uv build && uvx twine check --strict dist/*
```

CI (`.github/workflows/test.yml`) runs the tests on Python 3.9 to 3.14 and builds and installs the wheel in a fresh venv.

Rules for tests:

- Every new or changed rule gets a positive test and a negative (false-positive) test.
- Never commit a real secret. Build fake keys at runtime from pieces (`"sk-" + "ant-api03-" + ...`) so no full secret-shaped literal sits in the source and secret scanners stay quiet.

## Releases

1. Bump `version` in `pyproject.toml` and `__version__` in `keyscrub/__init__.py`.
2. Move the `[Unreleased]` entries in `CHANGELOG.md` under a new `## [x.y.z] - YYYY-MM-DD` heading and update the compare links.
3. Merge to `main`, then push a `vX.Y.Z` tag. `.github/workflows/publish.yml` builds with `uv`, publishes to PyPI with trusted publishing (environment `pypi`, no token in the repo) with attestations, then creates the GitHub Release from the changelog.
