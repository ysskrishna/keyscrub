"""stdlib logging integration.

* ScrubbingFilter - attach to a handler (or logger). Scrubs the formatted message,
  every argument, extra fields, exception tracebacks (logger.exception / exc_info),
  cached exc_text and stack_info.
* ScrubbingFormatter - wraps any Formatter and scrubs the final output string. It
  never touches the LogRecord, so it is the belt to the filter's braces.

Both fail closed: if scrubbing itself raises, the message and traceback are dropped
rather than passed on raw.
"""
from __future__ import annotations

import copy
import logging
import sys
from typing import Any, Optional

from .core import Scrubber

# Attributes every LogRecord has; anything else was added through extra={...}.
_STANDARD = set(logging.LogRecord("x", 0, "x", 0, "x", (), None).__dict__) | {"message", "asctime", "taskName"}
_PLAIN = (str, dict, list, tuple)


def _traceback_text(exc_info: Any) -> str:
    return logging.Formatter().formatException(exc_info)


class ScrubbingFilter(logging.Filter):
    """Attach to a handler or logger: handler.addFilter(ScrubbingFilter()).

    On Python 3.12+ the filter returns a scrubbed copy of the record, so other
    handlers that have no filter still see the original. Before 3.12 a filter cannot
    replace the record, so it is always scrubbed in place and every later handler
    sees the scrubbed version. On 3.12+ pass inplace=True to scrub in place there too.
    """

    def __init__(self, scrubber: Optional[Scrubber] = None, inplace: Optional[bool] = None):
        super().__init__()
        self._s = scrubber or Scrubber()
        # Before 3.12 a filter cannot replace the record, so a copy would be ignored and leak: always in place there.
        self._inplace = True if sys.version_info < (3, 12) else bool(inplace)

    def filter(self, record: logging.LogRecord):  # type: ignore[override]
        target = record if self._inplace else copy.copy(record)
        try:
            self._scrub(target)
        except Exception:  # fail closed: never pass a record we could not scrub
            target.msg = "[keyscrub: log message withheld because scrubbing failed]"
            target.args = ()
            target.exc_info = None
            target.exc_text = None
            target.stack_info = None
        return True if self._inplace else target

    # -- helpers ---------------------------------------------------------
    def _arg(self, a: Any) -> Any:
        if a is None or isinstance(a, (bool, int, float)):
            return a
        if isinstance(a, _PLAIN):
            return self._s.value(a)
        try:
            raw = str(a)
        except Exception:
            return a
        clean = self._s.text(raw)
        return a if clean is raw or clean == raw else clean

    def _scrub(self, r: logging.LogRecord) -> None:
        s = self._s
        try:
            rendered = r.getMessage()
        except Exception:
            rendered = None
        if rendered is not None:
            clean = s.text(rendered)
            if clean != rendered:
                r.msg, r.args = clean, ()
        else:  # bad format string / argument mismatch: scrub the pieces
            r.msg = s.value(r.msg) if isinstance(r.msg, _PLAIN) else self._arg(r.msg)
            if isinstance(r.args, dict):
                r.args = {k: self._arg(v) for k, v in r.args.items()}
            elif r.args:
                r.args = tuple(self._arg(v) for v in r.args)

        # tracebacks: logger.exception(...), exc_info=True, or an exc_text a formatter already cached
        ei = r.exc_info
        if ei and isinstance(ei, tuple) and ei[0] is not None:
            r.exc_text = s.text(r.exc_text or _traceback_text(ei))
            r.exc_info = None  # the raw exception object must not reach later handlers
        elif r.exc_text:
            r.exc_text = s.text(r.exc_text)
        if r.stack_info:
            r.stack_info = s.text(r.stack_info)

        # extra={...} fields
        for k in [k for k in r.__dict__ if k not in _STANDARD]:
            v = r.__dict__[k]
            if isinstance(v, _PLAIN):
                r.__dict__[k] = s.value(v)
            elif v is not None and not isinstance(v, (bool, int, float)):
                r.__dict__[k] = self._arg(v)


class ScrubbingFormatter(logging.Formatter):
    """Wrap another formatter and scrub whatever it produces (message, traceback, stack).

        handler.setFormatter(ScrubbingFormatter(logging.Formatter("%(asctime)s %(message)s")))
    """

    def __init__(self, formatter: Optional[logging.Formatter] = None, scrubber: Optional[Scrubber] = None):
        super().__init__()
        self._inner = formatter or logging.Formatter()
        self._s = scrubber or Scrubber()

    def format(self, record: logging.LogRecord) -> str:
        try:
            return self._s.text(self._inner.format(record))
        except Exception:
            return "[keyscrub: log line withheld because formatting or scrubbing failed]"
