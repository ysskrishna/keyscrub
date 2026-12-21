# KeyScrub

[![Tests](https://github.com/ysskrishna/keyscrub/actions/workflows/test.yml/badge.svg)](https://github.com/ysskrishna/keyscrub/actions/workflows/test.yml)
[![GitHub release](https://img.shields.io/github/v/release/ysskrishna/keyscrub)](https://github.com/ysskrishna/keyscrub/releases)
[![PyPI](https://img.shields.io/pypi/v/keyscrub)](https://pypi.org/project/keyscrub/)
[![PyPI Downloads](https://static.pepy.tech/personalized-badge/keyscrub?period=total&units=INTERNATIONAL_SYSTEM&left_color=GREY&right_color=BLUE&left_text=downloads)](https://pepy.tech/projects/keyscrub)
[![Context7](https://img.shields.io/badge/Context7-docs-18181B)](https://context7.com/ysskrishna/keyscrub)
[![Ask DeepWiki](https://img.shields.io/badge/DeepWiki-ask-18181B)](https://deepwiki.com/ysskrishna/keyscrub)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](https://github.com/ysskrishna/keyscrub/blob/main/LICENSE)
[![Author site](https://img.shields.io/badge/author-ysskrishna.space-informational)](https://ysskrishna.space)

Strip API keys and passwords out of LLM traces, OpenTelemetry spans and Python logs **before** a backend stores them. Pure Python, no native build, no required dependencies.

On 6-8 Dec 2026 an attacker broke into PostHog and took 329 third-party AI provider keys that customers had sent in plain text inside LLM traces, AI chats and SQL queries ([PostHog's write-up](https://posthog.com/blog/posthog-attack-dec-2026)). Any tool that stores prompts is a vault of keys. KeyScrub is a small, free, vendor-neutral piece that keeps them out.

## Features

- **Three entry points, one pattern set**: an OpenTelemetry exporter wrapper, a stdlib `logging` filter/formatter, and a CLI that scans or redacts files you already have
- **Works with any OTLP backend**: Langfuse, Phoenix, PostHog, Datadog, Jaeger and others. The wrapper sends a scrubbed copy and never modifies the original span
- **Tracebacks too**: `logger.exception()` output, chained exceptions, `exc_info`, `stack_info` and `extra` fields are scrubbed, and scrubbing fails closed
- **Fingerprinted markers**: each secret becomes `[REDACTED:openai:1a2b3c4d]`. The 8 hex characters are a SHA-256 fingerprint, so you can see that the same key leaked in many spans without storing it. The same secret gets the same fingerprint whatever pattern found it
- **Zero runtime dependencies**: OpenTelemetry is an optional extra. Python 3.9+. No Rust or other native extension, so it installs anywhere `pip` does, including slim containers, musl and serverless images

## Installation

```bash
pip install keyscrub            # core + CLI + logging filter
pip install "keyscrub[otel]"    # adds the OpenTelemetry exporter wrapper
```

## Usage

### OpenTelemetry: wrap the exporter

This example also needs the OTLP exporter: `pip install opentelemetry-exporter-otlp-proto-http`.

```python
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor
from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
from keyscrub.otel import ScrubbingSpanExporter

provider = TracerProvider()
provider.add_span_processor(BatchSpanProcessor(ScrubbingSpanExporter(OTLPSpanExporter())))
```

For every span the wrapper builds a scrubbed copy and passes that to the real exporter. It scrubs:

- the **span name**
- **span attributes** (nested lists too)
- **event names and event attributes** (including `exception.message` / `exception.stacktrace` from `record_exception` and the old `gen_ai.content.prompt` events)
- **link attributes**
- the **status description**
- **resource attributes**

Trace and span ids, timestamps, kind, links' contexts and the SDK's dropped-attribute/event/link counters are preserved. A span with nothing to scrub is passed through as the same object.

How this works with the SDK: a finished span is read-only, so a `SpanProcessor` cannot change it for the exporters that run after it. KeyScrub does not try. It builds a new `ReadableSpan` from public SDK classes (`ReadableSpan`, `Event`, `Link`, `Status`, `Resource`) and never writes to private SDK fields. The original span is left untouched, so a second exporter on the same provider (for example a local debug exporter) still sees its own, unmodified copy. Scope: spans only. OpenTelemetry Logs and Metrics are not wrapped, and instrumentation-scope attributes and attribute **names** are not scanned.

### Logging

```python
import logging
from keyscrub.logs import ScrubbingFilter, ScrubbingFormatter

handler = logging.StreamHandler()
handler.addFilter(ScrubbingFilter())                          # scrub the record
handler.setFormatter(ScrubbingFormatter(handler.formatter))   # optional: also scrub the final output
logging.getLogger().addHandler(handler)

try:
    call_api()
except Exception:
    logging.exception("call failed")   # the traceback is scrubbed too
```

`ScrubbingFilter` scrubs the rendered message (so `"password=%s", pw` is caught even though the name and value are separate), every argument including exception objects, `extra={...}` fields, the traceback from `logger.exception()` / `exc_info=`, a traceback a formatter already cached in `exc_text`, and `stack_info`. The raw exception object is dropped from the record so a later handler cannot format it unscrubbed. If scrubbing itself fails, the message is withheld rather than logged raw. On Python 3.12+ the filter works on a copy of the record, so other handlers without the filter are unaffected; on older versions it scrubs in place (a filter cannot replace the record there). `ScrubbingFormatter` wraps any `Formatter` and scrubs its output string, never touching the record.

### CLI: check what you already stored

```bash
keyscrub scan ./trace-export/        # prints file:line, kind, fingerprint (never the secret); exit 1 if any found
keyscrub scan --json logs/ > report.json
keyscrub redact export.jsonl -o export.clean.jsonl
```

Rotate any key `scan` finds. Redaction only protects data that has not been stored yet. Scanning source code with the generic rules will flag some literal test passwords; that is intended.

### Custom patterns

```python
import re
from keyscrub import Scrubber, Pattern
Scrubber(extra=[Pattern("internal", re.compile(r"acme_[0-9a-f]{16}"))])
# contextual: redact only group 1
Scrubber(extra=[Pattern("pin", re.compile(r"pin=(\d{6})"), group=1)])
```

### What it detects

| Group | Examples |
|---|---|
| Provider keys (by prefix) | Anthropic, OpenAI, OpenRouter, Google, xAI, Groq, Perplexity, Hugging Face, Replicate, GitHub, **GitLab** (`glpat-`, `glrt-`, `gldt-` and other `gl*-` tokens), AWS access key ids, Slack, Stripe, npm, PyPI, PostHog |
| Blobs | PEM private keys, JWTs, `Bearer` tokens (24+ chars) |
| **AWS secret access keys** | `aws_secret_access_key=...`, `AWS_SECRET_ACCESS_KEY: ...`, JSON `"SecretAccessKey": "..."`, and a 40-char secret right after an `AKIA...` id. A bare 40-char string with no name is *not* matched. |
| **Sensitive headers** | `Authorization: Bearer / Basic / Token ...`, `x-api-key`, `api-key`, `x-goog-api-key`, `xi-api-key`, `x-auth-token` and similar, in plain text, JSON or dict reprs |
| **Generic assignments** | `api_key`, `apikey`, `password`, `passwd`, `secret`, `secret_key`, `client_secret`, `access_token`, `auth_token`, `refresh_token` with `=` or `:`, quoted or not, also inside JSON and `OPENAI_API_KEY=...` style names |
| **URL credentials** | `scheme://user:password@host/path` becomes `scheme://user:[REDACTED:url-credentials:..]@host/path`. Only the password is removed. |
| **Secret-named fields** | In dicts, span/log attributes and `extra` fields, the string value of a key named `password`, `api_key`, `authorization` ... is redacted even if the value itself has no recognisable shape |

Contextual rules (generic assignments, headers) redact **only the value** and keep the name, so the line stays readable. To limit false positives a value must be 8+ characters and is skipped when it looks like a placeholder or code: `changeme`, `your_api_key`, `<token>`, `${DB_PASSWORD}`, `$TOKEN`, `%s`, `****`, `xxxxxxxx`, `os.environ.get(`, `settings.db_password`, `MY_ENV_VAR`, a bare lowercase word such as `credentials`, or an already-redacted marker. The trade-off: a password made only of lowercase letters (`correcthorse`) is treated as a variable name and not caught by the generic rule. Provider-prefixed keys have no such limit. The URL rule redacts any password, including the literal `password` in `user:password@host` examples, because a placeholder there is harmless to redact and a real one is not.

Pattern matching is a safety net, not a guarantee: a secret with no known prefix, name or field name will pass through. Keep secrets out of prompts, and keep raw content out of traces when you can. Add your own patterns with `extra=` (see [Custom patterns](#custom-patterns)).

### How KeyScrub differs from the alternatives

Other tools cover parts of this. Pick by what you need:

| | KeyScrub | [redact-secret-adapters](https://pypi.org/project/redact-secret-adapters/) | [llm-log-scrub](https://pypi.org/project/llm-log-scrub/) |
|---|---|---|---|
| What it is | Python library + CLI: OTel exporter wrapper, `logging` filter/formatter, file scanner | OTel span processor and `logging` filter over the separate `redact-secret` detection engine | CLI that redacts JSONL/text traces |
| Install footprint | Pure Python, no required deps, Python 3.9+ | Needs `redact-secret`, a **native (Rust) extension**, Python 3.10+; both were 0.1.x betas when this was written | Pure Python, no deps, Python 3.9+ |
| How OTel spans are redacted | Builds a scrubbed copy from public SDK classes; the original span is not modified | Writes to the SDK's private span fields (`_name`, `_status`, `_attributes`); drops a span it cannot redact | No OTel integration |
| Live logging + OTel + file scan in one package | Yes | Live logging and OTel; no file-scan CLI | File scan only; no live logging or OTel hook |
| Detection | Prefix patterns for AI/dev providers, AWS/GitLab, headers, assignments, URL credentials, fingerprints | Broader engine, with opt-in PII detection | Credentials plus PII (emails, phones, IPs) |

Choose **redact-secret-adapters** if you want a larger detector engine and optional PII detection and can accept a native dependency. Choose **llm-log-scrub** if you only need to clean trace files before sharing them, or need PII redaction. Choose **KeyScrub** if you want one small pure-Python package that protects live OTel exporters and `logging` and also checks files you already stored. KeyScrub does not detect PII such as emails or phone numbers.

(Comparison based on each project's PyPI page in Dec 2026; check their current docs.)

#### Versus the built-ins

| Tool | Gap KeyScrub fills |
|---|---|
| Logfire scrubbing | Its docs say it does not check message strings for patterns ("does not detect sensitive content in prose") |
| Langfuse `mask_otel_spans` | Only covers spans that leave through that Langfuse client; other exporters get an unmodified copy |
| LiteLLM `hide-secrets` | Enterprise-only, and only sees traffic through the LiteLLM proxy |
| Vendor SDK processors (Netra, Latitude) | Tied to one vendor and match few key formats |

## Development

```bash
git clone https://github.com/ysskrishna/keyscrub.git
cd keyscrub
uv sync --dev
uv run pytest
```

All test secrets are fake and assembled at runtime. See [AGENTS.md](AGENTS.md) for the layout and the release steps.

## Project links

- [PyPI package](https://pypi.org/project/keyscrub/)
- [Source code](https://github.com/ysskrishna/keyscrub)
- [Issue tracker](https://github.com/ysskrishna/keyscrub/issues)
- [Security policy](https://github.com/ysskrishna/keyscrub/security/policy)

## Built and maintained by

KeyScrub is built and maintained by:

| | Name | GitHub | Role |
|---|------|--------|------|
| <img src="https://github.com/ysskrishna.png?size=120" width="60" height="60" alt="Y. Siva Sai Krishna"> | **Y. Siva Sai Krishna** | [@ysskrishna](https://github.com/ysskrishna) | Creator |

## Changelog

See [CHANGELOG](CHANGELOG.md) for release history.

## Support

If you find this tool helpful:

- ⭐ Star the repository
- 🐛 [Report issues](https://github.com/ysskrishna/keyscrub/issues)
- 🔀 Submit pull requests
- 💝 [Sponsor on GitHub](https://github.com/sponsors/ysskrishna)

## License

MIT © [Y. Siva Sai Krishna](https://github.com/ysskrishna) - see [LICENSE](LICENSE) for details.

---

<p align="left">
  <a href="https://github.com/ysskrishna">Author's GitHub</a> •
  <a href="https://linkedin.com/in/ysskrishna">Author's LinkedIn</a> •
  <a href="https://ysskrishna.space">Author's site</a> •
  <a href="https://pypi.org/project/keyscrub/">Package on PyPI</a> •
  <a href="https://github.com/ysskrishna/keyscrub/issues">Report Issues</a>
</p>
