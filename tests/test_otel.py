import pytest

pytest.importorskip("opentelemetry.sdk")

from opentelemetry import trace
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor, SpanExportResult
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from opentelemetry.trace import Link, Status, StatusCode

from keyscrub import Scrubber
from keyscrub.otel import ScrubbingSpanExporter, scrub_span

KEY = "sk-" + "ant-api03-" + "A1b2C3d4E5f6G7h8I9j0" * 3
GL = "glp" + "at-" + "abcdEFGH1234wxyz5678_-QR"
PW = "hunter2" + "hunter2"


def _run(attrs, event_attrs=None, desc=None):
    mem = InMemorySpanExporter()
    raw = InMemorySpanExporter()
    tp = TracerProvider(resource=Resource.create({"service.name": "t"}))
    tp.add_span_processor(SimpleSpanProcessor(ScrubbingSpanExporter(mem)))
    tp.add_span_processor(SimpleSpanProcessor(raw))
    with tp.get_tracer("x").start_as_current_span("chat", attributes=attrs) as sp:
        if event_attrs is not None:
            sp.add_event("gen_ai.content.prompt", event_attrs)
        if desc:
            sp.set_status(Status(StatusCode.ERROR, desc))
    return mem.get_finished_spans()[0], raw.get_finished_spans()[0]


def test_attributes_events_status_scrubbed_original_untouched():
    out, orig = _run({"gen_ai.prompt": f"here is my key {KEY}", "gen_ai.request.model": "m", "n": 3},
                     {"content": f"again {KEY}"}, f"401 for {KEY}")
    assert KEY not in out.attributes["gen_ai.prompt"]
    assert out.attributes["gen_ai.request.model"] == "m" and out.attributes["n"] == 3
    assert KEY not in out.events[0].attributes["content"]
    assert KEY not in out.status.description and out.status.status_code == StatusCode.ERROR
    assert out.name == "chat" and out.context.trace_id == orig.context.trace_id
    assert out.resource.attributes["service.name"] == "t"
    assert KEY in orig.attributes["gen_ai.prompt"]  # other exporters keep their own copy


def test_clean_span_passes_through_same_object():
    out, orig = _run({"a": "b"}, {"c": "d"})
    assert out.attributes["a"] == "b" and out.events[0].attributes["c"] == "d"
    assert scrub_span(orig, Scrubber()) is orig


def test_export_result_and_shutdown_delegated():
    class Spy(InMemorySpanExporter):
        shut = False
        def shutdown(self):
            Spy.shut = True
            super().shutdown()
    spy = Spy()
    ex = ScrubbingSpanExporter(spy)
    assert ex.export([]) == SpanExportResult.SUCCESS
    ex.shutdown()
    assert Spy.shut
    assert ex.force_flush() in (True, False)


# ---- every location that can carry a secret ----------------------------------
def _linked_ctx():
    tp = TracerProvider()
    return tp.get_tracer("other").start_span("other").get_span_context()


def test_every_span_field_is_scrubbed_with_a_real_span():
    mem = InMemorySpanExporter()
    raw = InMemorySpanExporter()
    ctx = _linked_ctx()
    tp = TracerProvider(resource=Resource.create({"service.name": "svc", "deployment.api_key": KEY,
                                                  "db.url": "postgres://u:S3cr3tP4ss@h/db"}))
    tp.add_span_processor(SimpleSpanProcessor(ScrubbingSpanExporter(mem)))
    tp.add_span_processor(SimpleSpanProcessor(raw))
    sp = tp.get_tracer("x").start_span(
        f"POST /v1 token={KEY}",
        attributes={"prompt": f"use {KEY}", "password": PW, "tags": [f"a {KEY}", "clean"], "n": 7},
        links=[Link(ctx, {"link.note": f"from {GL}", "link.ok": "fine"})],
    )
    sp.add_event(f"retry with {KEY}", {"ev.body": f"Authorization: Bearer {PW}xyz", "ev.ok": "fine"})
    sp.add_event("second", {"ev.url": "https://bob:S3cr3tP4ss@host/x"})
    sp.set_status(Status(StatusCode.ERROR, f"401 invalid key {KEY}"))
    sp.end()

    out, orig = mem.get_finished_spans()[0], raw.get_finished_spans()[0]
    assert KEY in orig.name and KEY in orig.status.description  # the unscrubbed copy really had them

    # name
    assert KEY not in out.name and out.name.startswith("POST /v1 token=[REDACTED:anthropic:")
    # attributes (string, secret-named key, list element, untouched types)
    assert KEY not in out.attributes["prompt"] and PW not in out.attributes["password"]
    assert out.attributes["password"].startswith("[REDACTED:sensitive-field:")
    assert KEY not in out.attributes["tags"][0] and out.attributes["tags"][1] == "clean" and out.attributes["n"] == 7
    # events: name and attributes
    assert KEY not in out.events[0].name and out.events[0].name.startswith("retry with [REDACTED:")
    assert PW not in out.events[0].attributes["ev.body"] and out.events[0].attributes["ev.ok"] == "fine"
    assert "S3cr3tP4ss" not in out.events[1].attributes["ev.url"] and out.events[1].name == "second"
    assert [e.timestamp for e in out.events] == [e.timestamp for e in orig.events]
    # links: attributes, context preserved
    assert GL not in out.links[0].attributes["link.note"] and out.links[0].attributes["link.ok"] == "fine"
    assert out.links[0].context.span_id == ctx.span_id and out.links[0].context.trace_id == ctx.trace_id
    # status
    assert KEY not in out.status.description and out.status.status_code == StatusCode.ERROR
    # resource
    assert KEY not in out.resource.attributes["deployment.api_key"]
    assert "S3cr3tP4ss" not in out.resource.attributes["db.url"] and out.resource.attributes["service.name"] == "svc"
    # identity fields intact
    assert (out.context.trace_id, out.context.span_id, out.start_time, out.end_time, out.kind) == \
           (orig.context.trace_id, orig.context.span_id, orig.start_time, orig.end_time, orig.kind)
    # nothing anywhere
    blob = repr((out.name, dict(out.attributes), [(e.name, dict(e.attributes)) for e in out.events],
                 [dict(l.attributes) for l in out.links], out.status.description, dict(out.resource.attributes)))
    for secret in (KEY, GL, PW, "S3cr3tP4ss"):
        assert secret not in blob
    # the other exporter on the same provider still got the original
    assert KEY in orig.attributes["prompt"] and GL in orig.links[0].attributes["link.note"]
    assert KEY in orig.resource.attributes["deployment.api_key"]


@pytest.mark.parametrize("where", ["name", "attr", "event_name", "event_attr", "link_attr", "status", "resource"])
def test_each_location_alone_triggers_a_scrubbed_copy(where):
    ctx = _linked_ctx()
    res = Resource.create({"k": KEY}) if where == "resource" else Resource.create({"k": "v"})
    tp = TracerProvider(resource=res)
    mem = InMemorySpanExporter()
    tp.add_span_processor(SimpleSpanProcessor(ScrubbingSpanExporter(mem)))
    sp = tp.get_tracer("x").start_span(
        KEY if where == "name" else "n",
        attributes={"a": KEY if where == "attr" else "ok"},
        links=[Link(ctx, {"l": KEY if where == "link_attr" else "ok"})],
    )
    sp.add_event(KEY if where == "event_name" else "e", {"a": KEY if where == "event_attr" else "ok"})
    if where == "status":
        sp.set_status(Status(StatusCode.ERROR, KEY))
    sp.end()
    s = mem.get_finished_spans()[0]
    blob = repr((s.name, dict(s.attributes), [(e.name, dict(e.attributes)) for e in s.events],
                 [dict(l.attributes) for l in s.links], s.status.description, dict(s.resource.attributes)))
    assert KEY not in blob and "[REDACTED:anthropic:" in blob


def test_dropped_counters_and_exception_event_survive():
    mem = InMemorySpanExporter()
    tp = TracerProvider()
    tp.add_span_processor(SimpleSpanProcessor(ScrubbingSpanExporter(mem)))
    with tp.get_tracer("x").start_as_current_span("s") as sp:
        try:
            raise ValueError("bad key " + KEY)
        except ValueError as e:
            sp.record_exception(e)  # exception.message / exception.stacktrace attributes
        sp.set_attribute("a", "b")
    s = mem.get_finished_spans()[0]
    ev = s.events[0]
    assert ev.name == "exception" and KEY not in ev.attributes["exception.message"]
    assert KEY not in ev.attributes["exception.stacktrace"] and "ValueError" in ev.attributes["exception.stacktrace"]
    assert (s.dropped_attributes, s.dropped_events, s.dropped_links) == (0, 0, 0)


def test_custom_scrubber_is_used():
    import re
    from keyscrub import Pattern
    mem = InMemorySpanExporter()
    tp = TracerProvider()
    tp.add_span_processor(SimpleSpanProcessor(ScrubbingSpanExporter(
        mem, Scrubber(extra=[Pattern("internal", re.compile(r"acme_[0-9a-f]{16}"))], fingerprint=False))))
    with tp.get_tracer("x").start_as_current_span("acme_0123456789abcdef"):
        pass
    assert mem.get_finished_spans()[0].name == "[REDACTED:internal]"


def test_sdk_dropped_counters_are_preserved_on_a_scrubbed_copy():
    from opentelemetry.sdk.trace import SpanLimits
    mem, raw = InMemorySpanExporter(), InMemorySpanExporter()
    tp = TracerProvider(span_limits=SpanLimits(max_attributes=1, max_events=1))
    tp.add_span_processor(SimpleSpanProcessor(ScrubbingSpanExporter(mem)))
    tp.add_span_processor(SimpleSpanProcessor(raw))
    with tp.get_tracer("x").start_as_current_span("s") as sp:
        # which of two attributes/events the SDK keeps differs between SDK versions, so both carry the key
        sp.set_attribute("a", KEY)
        sp.set_attribute("b", KEY)
        sp.add_event("e1", {"k": KEY})
        sp.add_event("e2", {"k": KEY})
    out, orig = mem.get_finished_spans()[0], raw.get_finished_spans()[0]
    assert (orig.dropped_attributes, orig.dropped_events) == (1, 1)
    assert (out.dropped_attributes, out.dropped_events) == (1, 1)
    assert len(out.attributes) == 1 and len(out.events) == 1
    assert KEY not in repr((dict(out.attributes), [dict(e.attributes) for e in out.events]))
