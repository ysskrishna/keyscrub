"""OpenTelemetry integration.

An ended span is immutable and the SDK has no public way to edit one, so instead of
patching private fields keyscrub wraps the exporter:

    ScrubbingSpanExporter(OTLPSpanExporter())

For every span it builds a scrubbed copy with public SDK constructors and hands that to
the real exporter. The original span is never modified, so other exporters on the same
provider are unaffected. Scrubbed: span name, span attributes, event names and
attributes, link attributes, status description and resource attributes.
"""
from __future__ import annotations

from typing import Any, Dict, Optional, Sequence, Tuple

from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import Event, ReadableSpan
from opentelemetry.sdk.trace.export import SpanExporter, SpanExportResult
from opentelemetry.trace import Link, Status

from .core import Scrubber

try:  # keep the "dropped" counters the SDK reports for attributes, events and links
    from opentelemetry.attributes import BoundedAttributes
    from opentelemetry.sdk.util import BoundedList
except Exception:  # pragma: no cover
    BoundedAttributes = None  # type: ignore[assignment,misc]
    BoundedList = None  # type: ignore[assignment,misc]


def _attrs(scrubber: Scrubber, attrs: Any) -> Tuple[Any, bool]:
    """Return (attributes, changed). Unchanged attributes come back as the original object."""
    if attrs is None:
        return None, False
    d: Dict[str, Any] = dict(attrs)
    new = scrubber.value(d)
    if new is d:
        return attrs, False
    return new, True


def _bounded_attrs(attrs: Any, dropped: int = 0) -> Any:
    """Immutable attributes carrying the SDK's 'dropped' counter (older SDKs' encoders read it)."""
    if attrs is None or BoundedAttributes is None:
        return attrs
    try:
        ba = BoundedAttributes(maxlen=None, attributes=dict(attrs), immutable=True)
        ba.dropped = dropped
        return ba
    except Exception:  # pragma: no cover
        return attrs


def _bounded_list(items: list, dropped: int = 0) -> Any:
    if BoundedList is None:
        return items
    try:
        bl = BoundedList.from_seq(max(len(items), 1), items)
        bl.dropped = dropped
        return bl
    except Exception:  # pragma: no cover
        return items


def scrub_resource(resource: Optional[Resource], scrubber: Scrubber) -> Optional[Resource]:
    if resource is None:
        return None
    attrs, changed = _attrs(scrubber, resource.attributes)
    if not changed:
        return resource
    return Resource(dict(attrs), schema_url=resource.schema_url)


def scrub_span(span: ReadableSpan, scrubber: Scrubber, resource_cache: Optional[Dict[int, Tuple[Any, Any]]] = None) -> ReadableSpan:
    """Return span itself when it holds no secret, otherwise a scrubbed ReadableSpan copy."""
    changed = False

    name = span.name
    if isinstance(name, str):
        new_name = scrubber.text(name)
        changed |= new_name != name
        name = new_name

    attrs, c = _attrs(scrubber, span.attributes)
    changed |= c

    events = []
    ev_changed = False
    for ev in span.events or ():
        ev_name = scrubber.text(ev.name) if isinstance(ev.name, str) else ev.name
        ev_attrs, c = _attrs(scrubber, ev.attributes)
        if c or ev_name != ev.name:
            ev_changed = True
            events.append(Event(ev_name, _bounded_attrs(ev_attrs, getattr(ev, "dropped_attributes", 0)),
                                ev.timestamp, limit=None))
        else:
            events.append(ev)

    links = []
    link_changed = False
    for ln in span.links or ():
        ln_attrs, c = _attrs(scrubber, ln.attributes)
        if c:
            link_changed = True
            links.append(Link(ln.context, _bounded_attrs(ln_attrs, getattr(ln, "dropped_attributes", 0))))
        else:
            links.append(ln)

    status = span.status
    if status is not None and getattr(status, "description", None):
        desc = scrubber.text(status.description)
        if desc != status.description:
            status = Status(status.status_code, desc)
            changed = True

    resource = span.resource
    if resource is not None:
        cached = resource_cache.get(id(resource)) if resource_cache is not None else None
        if cached is not None and cached[0] is resource:
            new_res = cached[1]
        else:
            new_res = scrub_resource(resource, scrubber)
            if resource_cache is not None:
                if len(resource_cache) > 32:
                    resource_cache.clear()
                resource_cache[id(resource)] = (resource, new_res)
        if new_res is not resource:
            changed = True
            resource = new_res

    if not (changed or ev_changed or link_changed):
        return span
    return ReadableSpan(
        name=name,
        context=span.context,
        parent=span.parent,
        resource=resource,
        attributes=_bounded_attrs(attrs, getattr(span, "dropped_attributes", 0)),
        events=_bounded_list(events, getattr(span, "dropped_events", 0)),
        links=_bounded_list(links, getattr(span, "dropped_links", 0)),
        kind=span.kind,
        status=status,
        start_time=span.start_time,
        end_time=span.end_time,
        instrumentation_scope=span.instrumentation_scope,
    )


class ScrubbingSpanExporter(SpanExporter):
    """Wrap any SpanExporter; the wrapped exporter only ever sees scrubbed spans."""

    def __init__(self, exporter: SpanExporter, scrubber: Optional[Scrubber] = None):
        self._exporter = exporter
        self._scrubber = scrubber or Scrubber()
        self._resource_cache: Dict[int, Tuple[Any, Any]] = {}

    def export(self, spans: Sequence[ReadableSpan]) -> SpanExportResult:
        return self._exporter.export([scrub_span(s, self._scrubber, self._resource_cache) for s in spans])

    def shutdown(self) -> None:
        self._exporter.shutdown()

    def force_flush(self, timeout_millis: int = 30000) -> bool:
        return self._exporter.force_flush(timeout_millis)
