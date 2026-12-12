import io
import logging
import sys

import pytest

from keyscrub import Scrubber
from keyscrub.logs import ScrubbingFilter, ScrubbingFormatter

KEY = "sk-" + "ant-api03-" + "A1b2C3d4E5f6G7h8I9j0" * 3
GL = "glp" + "at-" + "abcdEFGH1234wxyz5678_-QR"
PW = "hunter2" + "hunter2"
_n = [0]


def _logger(handler_setup):
    _n[0] += 1
    log = logging.getLogger(f"ks-logs-{_n[0]}")
    log.setLevel(logging.DEBUG)
    log.propagate = False
    stream = io.StringIO()
    h = logging.StreamHandler(stream)  # a real stream handler
    h.setFormatter(logging.Formatter("%(levelname)s %(name)s %(message)s"))
    handler_setup(h)
    log.addHandler(h)
    return log, stream


def _raise_with_key():
    raise ValueError(f"401 Unauthorized for key {KEY}")


@pytest.mark.parametrize("inplace", [True, False])
def test_logger_exception_traceback_is_scrubbed(inplace):
    log, stream = _logger(lambda h: h.addFilter(ScrubbingFilter(inplace=inplace)))
    try:
        _raise_with_key()
    except ValueError:
        log.exception("call failed")
    out = stream.getvalue()
    assert KEY not in out
    assert "Traceback (most recent call last)" in out and "_raise_with_key" in out and "ValueError" in out
    assert "[REDACTED:anthropic:" in out


def test_exception_with_key_in_chained_cause_and_args():
    log, stream = _logger(lambda h: h.addFilter(ScrubbingFilter()))
    try:
        try:
            raise RuntimeError("inner " + KEY)
        except RuntimeError as e:
            raise ValueError("outer " + GL) from e
    except ValueError:
        log.exception("failed with %s and %s", KEY, GL)
    out = stream.getvalue()
    assert KEY not in out and GL not in out
    assert "direct cause" in out and out.count("[REDACTED:anthropic:") >= 2


def test_exc_info_true_error_and_exception_object_as_argument():
    log, stream = _logger(lambda h: h.addFilter(ScrubbingFilter()))
    try:
        _raise_with_key()
    except ValueError as e:
        log.error("oops", exc_info=True)
        log.error("failed: %s", e)          # the exception object itself as a %s argument
        log.warning("failed: %r", e)
        log.error("with tuple", exc_info=sys.exc_info())
    assert KEY not in stream.getvalue()
    assert stream.getvalue().count("Traceback") == 2


def test_message_args_dict_args_percent_style_and_extra():
    log, stream = _logger(lambda h: (h.addFilter(ScrubbingFilter()),
                                      h.setFormatter(logging.Formatter("%(message)s | %(ctx)s"))))
    log.info("token=%s", KEY, extra={"ctx": {"api_key": KEY}})
    log.info("password=%s", PW, extra={"ctx": "ok"})                # name and value only meet after formatting
    log.info("%(k)s", {"k": GL}, extra={"ctx": GL})
    log.info("plain %d%%", 50, extra={"ctx": "fine"})
    out = stream.getvalue()
    assert KEY not in out and GL not in out and PW not in out
    assert "plain 50% | fine" in out


def test_clean_record_is_left_alone_and_other_handlers_keep_raw_on_py312_copy():
    log, stream = _logger(lambda h: h.addFilter(ScrubbingFilter(inplace=False)))
    raw = []
    other = logging.Handler()
    other.emit = lambda r: raw.append(r.getMessage())
    log.addHandler(other)
    log.info("hello %s", "world")
    log.info("key %s", KEY)
    if sys.version_info >= (3, 12):
        assert raw == ["hello world", "key " + KEY]  # unfiltered handler still sees its own record
    else:
        assert raw == ["hello world", "key [REDACTED:anthropic:" + raw[1].split(":")[-1]]  # scrubbed in place
    assert KEY not in stream.getvalue() and "hello world" in stream.getvalue()


def test_cached_exc_text_and_stack_info_are_scrubbed_directly():
    rec = logging.LogRecord("n", logging.ERROR, __file__, 1, "msg", (), None)
    rec.exc_text = "Traceback...\nValueError: " + KEY
    rec.stack_info = "Stack (most recent call last):\n  File x\n    api_key = '" + KEY + "'"
    assert ScrubbingFilter(inplace=True).filter(rec) is True
    assert KEY not in rec.exc_text and KEY not in rec.stack_info


def test_stack_info_true_end_to_end():
    log, stream = _logger(lambda h: h.addFilter(ScrubbingFilter()))
    log.error("with stack %s", KEY, stack_info=True)
    out = stream.getvalue()
    assert KEY not in out and "Stack (most recent call last)" in out


def test_bad_format_string_is_still_scrubbed():
    rec = logging.LogRecord("n", logging.INFO, __file__, 1, "x %s %s", (KEY,), None)
    ScrubbingFilter(inplace=True).filter(rec)
    assert KEY not in repr(rec.__dict__)


def test_filter_fails_closed():
    class Boom(Scrubber):
        def text(self, text):
            raise RuntimeError("scrubber bug")

    rec = logging.LogRecord("n", logging.ERROR, __file__, 1, "key " + KEY, (), None)
    ScrubbingFilter(Boom(), inplace=True).filter(rec)
    assert KEY not in rec.getMessage() and rec.exc_info is None


def test_scrubbing_formatter_wraps_any_formatter_without_touching_the_record():
    log, stream = _logger(lambda h: h.setFormatter(
        ScrubbingFormatter(logging.Formatter("%(levelname)s %(message)s | %(funcName)s"))))
    try:
        _raise_with_key()
    except ValueError:
        log.exception("failed %s", KEY)
    out = stream.getvalue()
    assert KEY not in out and "Traceback" in out and "[REDACTED:anthropic:" in out

    rec = logging.LogRecord("n", logging.INFO, __file__, 1, "key %s", (KEY,), None)
    ScrubbingFormatter().format(rec)
    assert rec.args == (KEY,)  # record untouched


def test_scrubbing_formatter_fails_closed():
    class Boom(Scrubber):
        def text(self, text):
            raise RuntimeError("x")

    rec = logging.LogRecord("n", logging.INFO, __file__, 1, "key " + KEY, (), None)
    assert KEY not in ScrubbingFormatter(scrubber=Boom()).format(rec)


def test_control_without_filter_the_key_really_is_in_the_traceback():
    log, stream = _logger(lambda h: None)
    try:
        _raise_with_key()
    except ValueError:
        log.exception("failed %s", KEY)
    assert stream.getvalue().count(KEY) >= 2  # message and traceback: proves the tests above are meaningful
