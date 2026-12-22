# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed

- Removed CLAUDE.md, which only pointed at AGENTS.md, so Claude Code loads the repository rules.

## [1.0.2] - 2026-12-22

### Added

- Add Context7 and DeepWiki documentation badges to the README.

## [1.0.1] - 2026-12-15

### Changed

- Use the product title in the README

## [1.0.0] - 2026-12-13

### Added

- `ScrubbingSpanExporter`: wraps any OpenTelemetry span exporter and sends a scrubbed copy of each span. Covers the span name, attributes, event names and attributes (including `record_exception` messages and stack traces), link attributes, status description and resource attributes. The original span is not modified, so other exporters still see it unchanged
- `ScrubbingFilter` and `ScrubbingFormatter` for the standard `logging` module: scrub the rendered message, arguments, `extra` fields, tracebacks, cached `exc_text` and `stack_info`, and fail closed if scrubbing raises
- `keyscrub scan` (reports file, line, kind and fingerprint, never the secret; exit 1 on any hit, `--json` output) and `keyscrub redact` (writes a redacted copy of a file or stdin)
- Detection for provider key prefixes (Anthropic, OpenAI, OpenRouter, Google, xAI, Groq, Perplexity, Hugging Face, Replicate, GitHub, GitLab, AWS, Slack, Stripe, npm, PyPI, PostHog), PEM private keys, JWTs, bearer tokens, AWS secret access keys, sensitive headers, generic `api_key=` / `password:` assignments, URL credentials and secret-named dict fields
- Stable `[REDACTED:<kind>:<fingerprint>]` markers: the same secret gets the same SHA-256 fingerprint whichever rule found it
- Custom patterns through `Scrubber(extra=[Pattern(...)])`
- Zero runtime dependencies; OpenTelemetry is the optional `otel` extra
- Python 3.9+

[Unreleased]: https://github.com/ysskrishna/keyscrub/compare/v1.0.2...HEAD
[1.0.2]: https://github.com/ysskrishna/keyscrub/compare/v1.0.1...v1.0.2
[1.0.1]: https://github.com/ysskrishna/keyscrub/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/ysskrishna/keyscrub/releases/tag/v1.0.0
