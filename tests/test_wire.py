"""End to end: a real OTLP/HTTP exporter posts to a local server; no secret may be on the wire."""
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

pytest.importorskip("opentelemetry.exporter.otlp.proto.http.trace_exporter")

from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
from opentelemetry.proto.collector.trace.v1.trace_service_pb2 import ExportTraceServiceRequest
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.trace import Link, Status, StatusCode

from keyscrub.otel import ScrubbingSpanExporter

KEY = "sk-" + "ant-api03-" + "A1b2C3d4E5f6G7h8I9j0" * 3
GL = "glp" + "at-" + "abcdEFGH1234wxyz5678_-QR"
PW = "hunter2" + "hunter2"
SECRETS = (KEY, GL, PW, "S3cr3tP4ss", "".join(["wJalr", "XUtnFEMI", "/K7MDENG/", "bPxRfiCY", "EXAMPLEKEY"]))


def _serve(bodies):
    class H(BaseHTTPRequestHandler):
        def do_POST(self):
            bodies.append(self.rfile.read(int(self.headers["Content-Length"])))
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def _send(wrap, fill):
    bodies = []
    srv = _serve(bodies)
    try:
        ex = OTLPSpanExporter(endpoint=f"http://127.0.0.1:{srv.server_port}/v1/traces")
        tp = TracerProvider(resource=Resource.create({"service.name": "svc", "deploy.token": KEY,
                                                      "db.url": "postgres://u:S3cr3tP4ss@h/db"}))
        tp.add_span_processor(SimpleSpanProcessor(ScrubbingSpanExporter(ex) if wrap else ex))
        fill(tp)
        tp.shutdown()
    finally:
        srv.shutdown()
        srv.server_close()
    assert bodies, "nothing was exported"
    return bodies[0]


def _simple(tp):
    with tp.get_tracer("t").start_as_current_span("chat") as sp:
        sp.set_attribute("gen_ai.prompt", f"my key is {KEY}")


def _everywhere(tp):
    other = TracerProvider().get_tracer("o").start_span("o").get_span_context()
    sp = tp.get_tracer("t").start_span(
        f"call {KEY}",
        attributes={"gen_ai.prompt": f"my key is {KEY}", "aws": "aws_secret_access_key=" + SECRETS[4], "password": PW},
        links=[Link(other, {"why": f"gitlab {GL}"})],
    )
    sp.add_event(f"event {KEY}", {"hdr": f"Authorization: Bearer {PW}xyz", "url": "https://u:S3cr3tP4ss@h/p"})
    sp.set_status(Status(StatusCode.ERROR, f"bad key {KEY}"))
    sp.end()


@pytest.mark.parametrize("wrap", [False, True])
def test_key_on_the_wire_only_without_scrubber(wrap):
    body = _send(wrap, _simple)
    assert (KEY.encode() in body) is (not wrap)
    if wrap:
        assert b"[REDACTED:anthropic:" in body


def test_no_secret_in_any_field_on_the_wire():
    raw = _send(False, _everywhere)
    for s in SECRETS:
        assert s.encode() in raw, s  # the control: without keyscrub every secret really is on the wire
    body = _send(True, _everywhere)
    for s in SECRETS:
        assert s.encode() not in body, s
    # decode the protobuf and check each location holds a redaction marker
    req = ExportTraceServiceRequest()
    req.ParseFromString(body)
    rs = req.resource_spans[0]
    res = {a.key: a.value.string_value for a in rs.resource.attributes}
    assert res["deploy.token"].startswith("[REDACTED:") and "S3cr3tP4ss" not in res["db.url"] and res["service.name"] == "svc"
    span = rs.scope_spans[0].spans[0]
    assert span.name.startswith("call [REDACTED:anthropic:")
    attrs = {a.key: a.value.string_value for a in span.attributes}
    assert all("[REDACTED:" in attrs[k] for k in ("gen_ai.prompt", "aws", "password"))
    assert span.events[0].name.startswith("event [REDACTED:")
    ev = {a.key: a.value.string_value for a in span.events[0].attributes}
    assert ev["hdr"].startswith("Authorization: Bearer [REDACTED:") and ev["url"].startswith("https://u:[REDACTED:")
    assert "[REDACTED:gitlab:" in {a.key: a.value.string_value for a in span.links[0].attributes}["why"]
    assert span.status.message.startswith("bad key [REDACTED:") and span.status.code == 2
