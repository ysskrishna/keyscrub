from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Optional, Tuple

from .patterns import DEFAULT_PATTERNS, SENSITIVE_KEY, Pattern, looks_real


@dataclass(frozen=True)
class Hit:
    kind: str
    fingerprint: str  # first 8 hex of sha256, so repeat leaks can be correlated without keeping the key
    start: int
    end: int


def _fp(secret: str) -> str:
    return hashlib.sha256(secret.encode()).hexdigest()[:8]


class Scrubber:
    """Find and replace credentials in strings and nested JSON-like data.

    fingerprint=True (default) writes [REDACTED:openai:1a2b3c4d] so the same
    leaked key can be traced across spans without storing it.

    Besides pattern matching in strings, value() / attributes() also redact the
    string value of any dict key that is named like a secret (password, api_key,
    authorization ...) when the value is not a placeholder. Turn that off with
    scrub_keys=False.
    """

    def __init__(self, patterns: Optional[Iterable[Pattern]] = None, fingerprint: bool = True,
                 extra: Optional[Iterable[Pattern]] = None, scrub_keys: bool = True):
        self.patterns: List[Pattern] = list(patterns if patterns is not None else DEFAULT_PATTERNS)
        if extra:
            self.patterns.extend(extra)
        self.fingerprint = fingerprint
        self.scrub_keys = scrub_keys

    # -- strings ---------------------------------------------------------
    def find(self, text: str) -> List[Hit]:
        taken: List[Tuple[int, int]] = []
        hits: List[Hit] = []
        for pat in self.patterns:
            for m in pat.regex.finditer(text):
                s, e = m.span(pat.group)
                if s < 0 or e <= s or any(s < te and ts < e for ts, te in taken):
                    continue
                secret = text[s:e]
                if pat.check is not None and not pat.check(secret):
                    continue
                taken.append((s, e))
                hits.append(Hit(pat.name, _fp(secret), s, e))
        hits.sort(key=lambda h: h.start)
        return hits

    def _mark(self, kind: str, fingerprint: str) -> str:
        return f"[REDACTED:{kind}:{fingerprint}]" if self.fingerprint else f"[REDACTED:{kind}]"

    def scrub_text(self, text: str) -> Tuple[str, List[Hit]]:
        hits = self.find(text)
        if not hits:
            return text, hits
        out, pos = [], 0
        for h in hits:
            out.append(text[pos:h.start])
            out.append(self._mark(h.kind, h.fingerprint))
            pos = h.end
        out.append(text[pos:])
        return "".join(out), hits

    def text(self, text: str) -> str:
        return self.scrub_text(text)[0]

    # -- nested data -----------------------------------------------------
    def _field(self, key: Any, v: Any) -> Any:
        if self.scrub_keys and isinstance(key, str) and isinstance(v, str) and SENSITIVE_KEY.search(key) and looks_real(v):
            return self._mark("sensitive-field", _fp(v))
        return self.value(v)

    def value(self, v: Any) -> Any:
        """Scrub any JSON-like value. Returns the same object when nothing changed."""
        if isinstance(v, str):
            return self.scrub_text(v)[0]
        if isinstance(v, dict):
            new = {k: self._field(k, x) for k, x in v.items()}
            return v if all(new[k] is v[k] for k in v) else new
        if isinstance(v, (list, tuple)):
            new_l = [self.value(x) for x in v]
            if all(a is b for a, b in zip(new_l, v)):
                return v
            return tuple(new_l) if isinstance(v, tuple) else new_l
        return v

    def attributes(self, attrs: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
        return self.value(dict(attrs)) if attrs is not None else None
