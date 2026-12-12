"""Credential patterns for AI providers and common developer services.

Two kinds of pattern live here:

* Prefix patterns are anchored on a provider-specific prefix (sk-ant-, ghp_,
  glpat- ...), so ordinary prose never matches. Order matters: more specific
  prefixes come before generic ones (sk-ant- and sk-proj- before plain sk-).
* Contextual patterns match a name and a value (password=..., Authorization:
  Bearer ..., scheme://user:pw@host). Only the value (regex group "group") is
  redacted; the name and the rest of the line stay readable. A "check" function
  rejects placeholders and code-looking values (${DB_PASSWORD}, <token>,
  os.environ.get(, changeme ...) so normal text and source code are not
  over-scrubbed.

Prefix patterns come first in DEFAULT_PATTERNS, so a recognised key keeps its
provider name even when it sits inside api_key=...
"""
from __future__ import annotations

import re
from typing import Callable, List, NamedTuple, Optional


class Pattern(NamedTuple):
    name: str
    regex: "re.Pattern[str]"
    group: int = 0  # which regex group is the secret (0 = whole match)
    check: Optional[Callable[[str], bool]] = None  # return False to ignore a match


def _p(name: str, rx: str, group: int = 0, check: Optional[Callable[[str], bool]] = None, flags: int = 0) -> Pattern:
    return Pattern(name, re.compile(rx, flags), group, check)


# --------------------------------------------------------------------------
# value checks
# --------------------------------------------------------------------------
_PLACEHOLDER_WORDS = {
    "password", "passwd", "secret", "apikey", "api_key", "api-key", "token", "undefined", "redacted",
    "placeholder", "changeme", "change_me", "change-me", "example", "dummy", "testtest", "notasecret",
}
_PLACEHOLDER_START = re.compile(r"(?i)^(?:your|my|the|insert|replace|example|changeme|change[_\-]me|placeholder|dummy|xxx|todo|fixme)")
_CALL_OR_INDEX = re.compile(r"^[A-Za-z_][\w.]*[\[(]")
_DOTTED_IDENT = re.compile(r"^[a-z_][a-z0-9_]*(?:\.[a-z_][a-z0-9_]*)+$")
_UPPER_ENV = re.compile(r"^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$")
_LOWER_WORD = re.compile(r"^[a-z][a-z_]*$")  # a bare lowercase word reads as a variable name
_PRIVATE_IDENT = re.compile(r"^_[A-Za-z_]")
_TEMPLATE_START = "<{$%[(*@~"


def looks_real(value: str, min_len: int = 8) -> bool:
    """True when the value plausibly is a real secret rather than a placeholder or code."""
    v = value.strip().strip("` ")
    if len(v) < min_len:
        return False
    low = v.lower()
    if v[0] in _TEMPLATE_START or low in _PLACEHOLDER_WORDS or "redacted" in low:
        return False
    if _PLACEHOLDER_START.match(v):
        return False
    if len(set(low)) <= 2:  # xxxxxxxx, 00000000, ********
        return False
    if _CALL_OR_INDEX.match(v) or _DOTTED_IDENT.match(v) or _UPPER_ENV.match(v) or _LOWER_WORD.match(v) or _PRIVATE_IDENT.match(v):
        return False
    return True


def _url_password_ok(value: str) -> bool:
    """URL passwords: only skip templating and values that are already redacted."""
    return bool(value) and value[0] not in "<{$%*" and "redacted" not in value.lower()


# --------------------------------------------------------------------------
# regex building blocks
# --------------------------------------------------------------------------
# Boundaries: a key may not be glued to more key characters on either side.
_L = r"(?<![A-Za-z0-9_\-])"
_R = r"(?![A-Za-z0-9_\-])"

# name <quote?> : or = <quote?> value -- also matches JSON-escaped text (\"name\":\"value\")
_Q = r"""["'\\]{0,3}"""
_SEP = _Q + r"[ \t]*[:=][ \t]*" + _Q  # same line only: a name at the end of one line is not a name for the next
# a value: no whitespace/quotes/separators, and does not swallow trailing sentence punctuation
_VAL = r"""([^\s"'\\,;&]*[^\s"'\\,;&.)\]}>])"""

_SENSITIVE_NAMES = (
    r"(?:api[_\-]?key|apikey|password|passwd|secret|secret[_\-]?key|access[_\-]?token|auth[_\-]?token"
    r"|client[_\-]?secret|refresh[_\-]?token|private[_\-]?token)"
)
_AWS_SECRET_NAME = r"(?:aws_?secret_?(?:access_?)?key|secret_?access_?key)"
_HEADER_NAMES = (
    r"(?:x-api-key|x-auth-token|x-access-token|x-goog-api-key|xi-api-key|api-key|ocp-apim-subscription-key"
    r"|proxy-authorization|x-amz-security-token)"
)

DEFAULT_PATTERNS: List[Pattern] = [
    # ---- prefix patterns -------------------------------------------------
    _p("anthropic", _L + r"sk-ant-[A-Za-z0-9_\-]{20,}"),
    _p("openrouter", _L + r"sk-or-v1-[A-Za-z0-9]{32,}"),
    _p("openai", _L + r"sk-(?:proj-|svcacct-|admin-)[A-Za-z0-9_\-]{20,}"),
    _p("openai", _L + r"sk-[A-Za-z0-9]{32,}" + _R),
    _p("google-api", _L + r"AIza[0-9A-Za-z_\-]{35}" + _R),
    _p("xai", _L + r"xai-[A-Za-z0-9]{40,}"),
    _p("groq", _L + r"gsk_[A-Za-z0-9]{40,}"),
    _p("perplexity", _L + r"pplx-[A-Za-z0-9]{32,}"),
    _p("huggingface", _L + r"hf_[A-Za-z0-9]{30,}" + _R),
    _p("replicate", _L + r"r8_[A-Za-z0-9]{30,}"),
    _p("github", _L + r"github_pat_[A-Za-z0-9_]{50,}"),
    _p("github", _L + r"gh[pousr]_[A-Za-z0-9]{36,}"),
    # GitLab personal/project/group (glpat), runner (glrt), deploy (gldt), pipeline trigger (glptt),
    # feed (glft), incoming mail (glimt), agent (glagent), CI build (glcbt), SCIM (glsoat), OAuth app (gloas).
    # Routable tokens may carry a ".01.xxxxxxxx" suffix.
    _p("gitlab", _L + r"gl(?:pat|rt|dt|ptt|ft|imt|agent|cbt|soat|oas)-[A-Za-z0-9_\-]{20,}(?:\.[A-Za-z0-9_\-]+)*"),
    _p("aws-access-key", _L + r"(?:AKIA|ASIA)[A-Z0-9]{16}" + _R),
    _p("slack", _L + r"xox[abprs]-[A-Za-z0-9\-]{10,}"),
    _p("stripe", _L + r"(?:sk|rk)_live_[A-Za-z0-9]{20,}"),
    _p("npm", _L + r"npm_[A-Za-z0-9]{36}" + _R),
    _p("pypi", _L + r"pypi-AgE[A-Za-z0-9_\-]{50,}"),
    _p("posthog", _L + r"ph[cx]_[A-Za-z0-9]{30,}"),
    _p("private-key", r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----[\s\S]*?(?:-----END (?:[A-Z]+ )?PRIVATE KEY-----|$)"),
    _p("jwt", _L + r"eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}"),
    _p("bearer", r"(?i)(?<=\bBearer )[A-Za-z0-9._~+/\-]{24,}=*"),
    # ---- contextual patterns (only the value is redacted) ------------------
    # AWS secret access key: 40 base64 chars next to its name, or right after an access key id.
    _p("aws-secret-key", _AWS_SECRET_NAME + _SEP + r"([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])", group=1, flags=re.I),
    _p("aws-secret-key",
       r"(?:AKIA|ASIA)[A-Z0-9]{16}" + r"""["'\\\s,;:=>]{1,8}""" + r"(?<![A-Za-z0-9/+=])([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])",
       group=1),
    # Authorization: Bearer|Basic|Token ... (any scheme), also in JSON / dict reprs
    _p("authorization-header",
       r"\bauthorization" + _SEP + r"(?:(?:Bearer|Basic|Token|Bot|Negotiate|NTLM)[ \t]+)?" + _VAL,
       group=1, check=looks_real, flags=re.I),
    # x-api-key: ..., api-key: ... and friends
    _p("api-key-header", r"(?<![A-Za-z0-9])" + _HEADER_NAMES + _SEP + _VAL, group=1, check=looks_real, flags=re.I),
    # scheme://user:password@host -> only the password
    _p("url-credentials", r"\b[A-Za-z][A-Za-z0-9+.\-]*://[^\s/:@\"'<>?#]*:([^\s/\"'<>\\?#]+)@",
       group=1, check=_url_password_ok),
    # api_key=..., password: ..., secret=..., access_token=..., auth_token=...
    _p("sensitive-assignment", _SENSITIVE_NAMES + _SEP + _VAL, group=1, check=looks_real, flags=re.I),
]

# Dict / attribute names whose string value is treated as a secret (see Scrubber.value).
SENSITIVE_KEY = re.compile(
    r"(?i)(?:api[_\-]?key|apikey|password|passwd|secret|secret[_\-]?key|access[_\-]?token|auth[_\-]?token"
    r"|client[_\-]?secret|refresh[_\-]?token|private[_\-]?token|authorization|x-api-key|api-key)$"
)
