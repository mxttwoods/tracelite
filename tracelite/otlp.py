"""OpenTelemetry interop over OTLP/HTTP JSON.

to_otlp() turns stored traces into an OTLP ExportTraceServiceRequest that uses the
OpenTelemetry GenAI semantic conventions (gen_ai.*), plus the langfuse.* attributes that
Langfuse reads. Use it to move your history into Langfuse, Phoenix or any collector that
accepts OTLP/HTTP JSON once your team has one.

from_otlp() reads the same shape back, so tracelite also accepts spans from any
GenAI-instrumented app that exports OTLP/HTTP JSON to /v1/traces.

The GenAI conventions are still marked Development upstream; names follow
github.com/open-telemetry/semantic-conventions-genai as of late 2026.
"""
from __future__ import annotations

import hashlib
import json
import urllib.request
from datetime import datetime, timezone
from typing import Any, Iterable, Iterator

KIND_INTERNAL, KIND_CLIENT = 1, 3
STATUS_OK, STATUS_ERROR = 1, 2


def _hex(value: str, nbytes: int) -> str:
    return hashlib.sha256(value.encode()).hexdigest()[: nbytes * 2]


def _attr(key: str, value: Any) -> dict | None:
    if value is None or value == "":
        return None
    if isinstance(value, bool):
        v = {"boolValue": value}
    elif isinstance(value, int):
        v = {"intValue": str(value)}
    elif isinstance(value, float):
        v = {"doubleValue": value}
    elif isinstance(value, (list, tuple)):
        v = {"arrayValue": {"values": [{"stringValue": str(x)} for x in value]}}
    else:
        v = {"stringValue": str(value)}
    return {"key": key, "value": v}


def _attrs(pairs: dict[str, Any]) -> list[dict]:
    return [a for a in (_attr(k, v) for k, v in pairs.items()) if a]


def _ns(ms: int | None) -> str:
    return str(int(ms or 0) * 1_000_000)


def _iso(ms: int) -> str:
    try:
        return datetime.fromtimestamp(ms / 1000, tz=timezone.utc).isoformat().replace("+00:00", "Z")
    except (OSError, OverflowError, ValueError, TypeError):
        return str(ms)


def to_otlp(conn, trace_ids: Iterable[str], content: bool = True, service: str = "pi") -> dict:
    spans_out = []
    for tid in trace_ids:
        t = conn.execute("SELECT * FROM trace_stats WHERE id = ?", (tid,)).fetchone()
        if t is None:
            continue
        otel_trace = _hex(tid, 16)
        root = _hex(tid + ":root", 8)
        spans_out.append({
            "traceId": otel_trace, "spanId": root, "name": f"invoke_agent {service}", "kind": KIND_INTERNAL,
            "startTimeUnixNano": _ns(t["started_at"]), "endTimeUnixNano": _ns(t["ended_at"] or t["started_at"]),
            "status": {"code": STATUS_ERROR if t["status"] == "error" else STATUS_OK},
            "attributes": _attrs({
                "gen_ai.operation.name": "invoke_agent", "gen_ai.agent.name": service,
                "gen_ai.conversation.id": t["session_id"], "langfuse.session.id": t["session_id"],
                "langfuse.trace.name": f"{service} run", "langfuse.observation.type": "agent",
                "langfuse.observation.input": t["input"] if content else None,
                "langfuse.observation.output": t["output"] if content else None,
                "tracelite.trace.id": tid, "tracelite.status": t["status"], "tracelite.cwd": t["cwd"],
                "tracelite.verdict": t["verdict"],
            }),
        })
        for s in conn.execute("SELECT * FROM spans WHERE trace_id = ? ORDER BY seq", (tid,)):
            parent = _hex(s["parent_id"], 8) if s["parent_id"] else root
            common = {"traceId": otel_trace, "spanId": _hex(s["id"], 8), "parentSpanId": parent,
                      "startTimeUnixNano": _ns(s["started_at"]), "endTimeUnixNano": _ns(s["ended_at"] or s["started_at"]),
                      "status": {"code": STATUS_ERROR, "message": (s["error"] or "")[:500]} if s["status"] == "error"
                      else {"code": STATUS_OK}}
            if s["kind"] == "llm":
                input_total = sum(s[k] or 0 for k in ("input_tokens", "cache_read", "cache_write"))
                a = {
                    "gen_ai.operation.name": "chat", "gen_ai.provider.name": s["provider"],
                    "gen_ai.request.model": s["model"], "gen_ai.response.model": s["model"],
                    "gen_ai.usage.input_tokens": input_total, "gen_ai.usage.output_tokens": s["output_tokens"],
                    "gen_ai.usage.cache_read.input_tokens": s["cache_read"] or None,
                    "gen_ai.usage.cache_write.input_tokens": s["cache_write"] or None,
                    "gen_ai.usage.cost": s["cost"],
                    "gen_ai.response.finish_reasons": [s["stop_reason"]] if s["stop_reason"] else None,
                    "langfuse.observation.type": "generation",
                    "langfuse.observation.output": s["output"] if content else None,
                    "error.type": "provider_error" if s["status"] == "error" else None,
                }
                if s["ttft_ms"] is not None and s["started_at"]:
                    a["langfuse.observation.completion_start_time"] = _iso(s["started_at"] + s["ttft_ms"])
                spans_out.append({**common, "name": f"chat {s['model']}", "kind": KIND_CLIENT, "attributes": _attrs(a)})
            elif s["kind"] == "tool":
                try:
                    attrs = json.loads(s["attrs"] or "{}")
                except (TypeError, ValueError, json.JSONDecodeError):
                    attrs = {}
                if not isinstance(attrs, dict):
                    attrs = {}
                spans_out.append({**common, "name": f"execute_tool {s['name']}", "kind": KIND_INTERNAL,
                                  "attributes": _attrs({
                                      "gen_ai.operation.name": "execute_tool", "gen_ai.tool.name": s["name"],
                                      "gen_ai.tool.call.id": attrs.get("tool_call_id"),
                                      "gen_ai.tool.call.arguments": s["input"] if content else None,
                                      "gen_ai.tool.call.result": s["output"] if content else None,
                                      "error.type": "tool_error" if s["status"] == "error" else None,
                                      "langfuse.observation.type": "tool",
                                  })})
            else:
                spans_out.append({**common, "name": s["kind"], "kind": KIND_INTERNAL,
                                  "attributes": _attrs({"langfuse.observation.type": "span"})})
    return {"resourceSpans": [{
        "resource": {"attributes": _attrs({"service.name": service})},
        "scopeSpans": [{"scope": {"name": "tracelite"}, "spans": spans_out}],
    }]}


def post(endpoint: str, payload: dict, headers: dict[str, str] | None = None, timeout: float = 30) -> int:
    req = urllib.request.Request(endpoint, data=json.dumps(payload).encode(), method="POST",
                                 headers={"Content-Type": "application/json", **(headers or {})})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.status


# --- ingest -----------------------------------------------------------------------------

def _value(v: dict) -> Any:
    if "stringValue" in v:
        return v["stringValue"]
    if "intValue" in v:
        return int(v["intValue"])
    if "doubleValue" in v:
        return float(v["doubleValue"])
    if "boolValue" in v:
        return bool(v["boolValue"])
    if "arrayValue" in v:
        return [_value(x) for x in v["arrayValue"].get("values", [])]
    return None


def _ms(nanos: Any) -> int | None:
    return int(int(nanos) // 1_000_000) if nanos not in (None, "", "0", 0) else None


def from_otlp(body: dict) -> Iterator[dict[str, Any]]:
    """Map OTLP spans to tracelite records. Spans without gen_ai.* attributes are kept as
    generic spans so nothing is silently dropped."""
    if not isinstance(body, dict):
        raise ValueError("OTLP body must be a JSON object")
    for rs in body.get("resourceSpans", []):
        resource = {a["key"]: _value(a["value"]) for a in rs.get("resource", {}).get("attributes", [])}
        service = resource.get("service.name", "otlp")
        for ss in rs.get("scopeSpans", []):
            for sp in ss.get("spans", []):
                a = {x["key"]: _value(x["value"]) for x in sp.get("attributes", [])}
                trace_id = a.get("tracelite.trace.id") or f"otlp:{sp['traceId']}"
                op = a.get("gen_ai.operation.name")
                error = (sp.get("status") or {}).get("code") == STATUS_ERROR
                if not sp.get("parentSpanId") or op == "invoke_agent":
                    session = a.get("gen_ai.conversation.id") or a.get("langfuse.session.id") or a.get("session.id")
                    if session:
                        yield {"type": "session", "id": session, "source": "otlp", "agent": service}
                    yield {"type": "trace", "id": trace_id, "session_id": session,
                           "started_at": _ms(sp.get("startTimeUnixNano")), "ended_at": _ms(sp.get("endTimeUnixNano")),
                           "input": a.get("langfuse.observation.input") or a.get("input.value"),
                           "output": a.get("langfuse.observation.output") or a.get("output.value"),
                           "status": a.get("tracelite.status") or ("error" if error else "ok"),
                           "cwd": a.get("tracelite.cwd")}
                    if op == "invoke_agent" or not op:
                        continue
                kind = {"chat": "llm", "text_completion": "llm", "generate_content": "llm",
                        "execute_tool": "tool"}.get(op, "span")
                inp = a.get("gen_ai.usage.input_tokens")
                cr, cw = a.get("gen_ai.usage.cache_read.input_tokens"), a.get("gen_ai.usage.cache_write.input_tokens")
                finish = a.get("gen_ai.response.finish_reasons")
                parent = sp.get("parentSpanId")
                yield {"type": "span", "id": f"otlp:{sp['traceId']}:{sp['spanId']}", "trace_id": trace_id,
                       "parent_id": f"otlp:{sp['traceId']}:{parent}" if parent and kind == "tool" else None,
                       "kind": kind, "name": a.get("gen_ai.tool.name") or a.get("gen_ai.request.model") or sp.get("name"),
                       "started_at": _ms(sp.get("startTimeUnixNano")), "ended_at": _ms(sp.get("endTimeUnixNano")),
                       "status": "error" if error else "ok",
                       "error": (sp.get("status") or {}).get("message") if error else None,
                       "provider": a.get("gen_ai.provider.name") or a.get("gen_ai.system"),
                       "model": a.get("gen_ai.response.model") or a.get("gen_ai.request.model"),
                       "input_tokens": (inp - (cr or 0) - (cw or 0)) if isinstance(inp, int) else None,
                       "output_tokens": a.get("gen_ai.usage.output_tokens"), "cache_read": cr, "cache_write": cw,
                       "cost": a.get("gen_ai.usage.cost"),
                       "stop_reason": finish[0] if isinstance(finish, list) and finish else None,
                       "input": a.get("gen_ai.tool.call.arguments"),
                       "output": a.get("gen_ai.tool.call.result") or a.get("langfuse.observation.output"),
                       "attrs": {"tool_call_id": a.get("gen_ai.tool.call.id"), "otel_name": sp.get("name")}}
