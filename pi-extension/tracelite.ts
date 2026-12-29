/**
 * tracelite: send pi runs to a local tracelite server (see README.md).
 *
 * One trace per prompt. Each model request is an llm span with tokens, cost, time to first
 * token and HTTP errors; each tool execution is a tool span with arguments, result and its
 * real duration. Records are batched and posted to TRACELITE_URL (default
 * http://127.0.0.1:7411). If the server is down, pi is unaffected: records are kept in
 * memory (up to 5000) and retried, and `tracelite import-pi` can backfill from session files.
 *
 * Commands:
 *   /trace                      show the last run's URL
 *   /trace good [note]          mark the last run as a pass
 *   /trace bad [note] #label    mark it as a fail; #words become failure labels
 *
 * Env: TRACELITE_URL, TRACELITE_DISABLED=1. Content redaction happens in the server
 * (TRACELITE_CAPTURE there).
 */
import type { ExtensionAPI, ExtensionContext } from "@earendil-works/pi-coding-agent";
import { randomUUID } from "node:crypto";

const BASE = (process.env.TRACELITE_URL ?? "http://127.0.0.1:7411").replace(/\/+$/, "");
const FLUSH_MS = 2_000;
const MAX_QUEUE = 5_000;
const STATUS_KEY = "tracelite";

type Rec = Record<string, unknown>;

function textOf(content: unknown): string {
	if (typeof content === "string") return content;
	if (!Array.isArray(content)) return "";
	return content
		.map((b: any) => (b?.type === "text" ? (b.text ?? "") : b?.type === "image" ? "[image]" : ""))
		.filter(Boolean)
		.join("\n");
}

function json(value: unknown): string | undefined {
	if (value === undefined) return undefined;
	try {
		return JSON.stringify(value);
	} catch {
		return String(value);
	}
}

export default function tracelite(pi: ExtensionAPI) {
	if (process.env.TRACELITE_DISABLED === "1") return;

	let queue: Rec[] = [];
	let timer: ReturnType<typeof setTimeout> | undefined;
	let offline = false;
	let lastCtx: ExtensionContext | undefined;

	let sessionId: string | undefined;
	let trace: { id: string; seq: number; lastStop?: string; lastText?: string } | undefined;
	let lastTraceId: string | undefined;
	let turn: { spanId: string; startedAt: number; firstTokenAt?: number; httpErrors: number[] } | undefined;
	const toolParent = new Map<string, string>(); // toolCallId -> llm span id
	const toolStart = new Map<string, { at: number; args: unknown }>();

	const setStatus = (text: string | undefined) => {
		if (lastCtx?.hasUI) lastCtx.ui.setStatus(STATUS_KEY, text);
	};

	async function flush(): Promise<void> {
		if (timer) {
			clearTimeout(timer);
			timer = undefined;
		}
		if (queue.length === 0) return;
		const batch = queue;
		queue = [];
		try {
			const res = await fetch(`${BASE}/api/ingest`, {
				method: "POST",
				headers: { "content-type": "application/json" },
				body: JSON.stringify({ v: 1, records: batch }),
				signal: AbortSignal.timeout(5_000),
			});
			await res.body?.cancel();
			if (!res.ok) throw new Error(`HTTP ${res.status}`);
			if (offline) setStatus(undefined);
			offline = false;
		} catch {
			queue = batch.concat(queue).slice(-MAX_QUEUE);
			if (!offline) setStatus("tracelite offline");
			offline = true;
		}
	}

	function push(rec: Rec) {
		queue.push(rec);
		if (queue.length > MAX_QUEUE) queue.splice(0, queue.length - MAX_QUEUE);
		if (!timer) {
			timer = setTimeout(() => void flush(), FLUSH_MS);
			timer.unref?.();
		}
	}

	function startTrace(input: string, ctx: ExtensionContext, trigger: string) {
		trace = { id: randomUUID(), seq: 0 };
		toolParent.clear();
		toolStart.clear();
		push({
			type: "trace",
			id: trace.id,
			session_id: sessionId,
			started_at: Date.now(),
			input,
			status: "running",
			model: ctx.model?.id,
			cwd: ctx.cwd,
			attrs: { trigger, thinking_level: ctx.thinkingLevel },
		});
	}

	function endTrace(status: string) {
		if (!trace) return;
		push({ type: "trace", id: trace.id, ended_at: Date.now(), status, output: trace.lastText || undefined });
		lastTraceId = trace.id;
		trace = undefined;
		turn = undefined;
	}

	pi.on("session_start", (_event, ctx) => {
		lastCtx = ctx;
		sessionId = ctx.sessionManager.getSessionId();
		push({
			type: "session",
			id: sessionId,
			source: "pi-plugin",
			agent: "pi",
			cwd: ctx.cwd,
			name: ctx.sessionManager.getSessionName?.() ?? undefined,
			started_at: Date.now(),
			file: ctx.sessionManager.getSessionFile() ?? undefined,
		});
	});

	pi.on("session_info_changed", (event) => {
		if (sessionId && event.name) push({ type: "session", id: sessionId, name: event.name });
	});

	pi.on("before_agent_start", (event, ctx) => {
		lastCtx = ctx;
		if (trace) return; // a continuation of the run already being traced
		if (event.messageType === "user") startTrace(event.prompt ?? "", ctx, "user");
		else {
			const m: any = event.message;
			startTrace(`[${m?.customType ?? "custom"}] ${textOf(m?.content)}`, ctx, "custom_message");
		}
	});

	pi.on("turn_start", (_event, ctx) => {
		lastCtx = ctx;
		if (!trace) startTrace("(no user prompt)", ctx, "unannounced");
		turn = { spanId: randomUUID(), startedAt: Date.now(), httpErrors: [] };
	});

	pi.on("after_provider_response", (event) => {
		if (turn && event.status >= 400) turn.httpErrors.push(event.status);
	});

	pi.on("message_update", (event) => {
		if (turn && !turn.firstTokenAt && (event.message as any)?.role === "assistant") turn.firstTokenAt = Date.now();
	});

	pi.on("message_end", (event) => {
		const m: any = event.message;
		if (m?.role !== "assistant" || !trace) return;
		const now = Date.now();
		const t = turn ?? { spanId: randomUUID(), startedAt: now, firstTokenAt: undefined, httpErrors: [] };
		const content: any[] = Array.isArray(m.content) ? m.content : [];
		const calls = content.filter((c) => c?.type === "toolCall");
		for (const c of calls) toolParent.set(c.id, t.spanId);
		const usage = m.usage ?? {};
		const stop: string | undefined = m.stopReason;
		trace.seq += 1;
		trace.lastStop = stop;
		const text = textOf(content);
		if (text) trace.lastText = text;
		push({
			type: "span",
			id: t.spanId,
			trace_id: trace.id,
			kind: "llm",
			name: m.model,
			seq: trace.seq,
			started_at: t.startedAt,
			ended_at: now,
			status: stop === "error" ? "error" : stop === "aborted" ? "aborted" : "ok",
			error: m.errorMessage,
			provider: m.provider,
			model: m.model,
			input_tokens: usage.input,
			output_tokens: usage.output,
			cache_read: usage.cacheRead,
			cache_write: usage.cacheWrite,
			cost: usage.cost?.total,
			ttft_ms: t.firstTokenAt ? t.firstTokenAt - t.startedAt : undefined,
			stop_reason: stop,
			output: text,
			attrs: {
				tool_calls: calls.map((c) => c.name),
				thinking_chars: content.filter((c) => c?.type === "thinking").reduce((n, c) => n + (c.thinking?.length ?? 0), 0),
				reasoning_tokens: usage.reasoning,
				http_errors: t.httpErrors.length ? t.httpErrors : undefined,
				thinking_level: m.thinkingLevel,
				response_model: m.responseModel,
			},
		});
		turn = undefined;
	});

	pi.on("tool_execution_start", (event) => {
		toolStart.set(event.toolCallId, { at: Date.now(), args: event.args });
	});

	pi.on("tool_execution_end", (event) => {
		if (!trace) return;
		const start = toolStart.get(event.toolCallId);
		toolStart.delete(event.toolCallId);
		const now = Date.now();
		const output = textOf(event.result?.content ?? event.result);
		const parent = event.parentToolCallId
			? `${trace.id}:${event.parentToolCallId}`
			: toolParent.get(event.toolCallId);
		trace.seq += 1;
		push({
			type: "span",
			id: `${trace.id}:${event.toolCallId}`,
			trace_id: trace.id,
			parent_id: parent,
			kind: "tool",
			name: event.toolName,
			seq: trace.seq,
			started_at: event.durationMs != null ? now - event.durationMs : (start?.at ?? now),
			ended_at: now,
			status: event.isError ? "error" : "ok",
			error: event.isError ? output.slice(0, 2000) : undefined,
			input: json(start?.args),
			output,
			attrs: {
				tool_call_id: event.toolCallId,
				parent_tool_call_id: event.parentToolCallId,
				output_chars: output.length,
				ran: event.durationMs != null,
			},
		});
	});

	pi.on("session_compact", (event) => {
		if (!trace) return;
		const e: any = event.compactionEntry ?? {};
		const usage = e.usage ?? {};
		trace.seq += 1;
		push({
			type: "span",
			id: randomUUID(),
			trace_id: trace.id,
			kind: "compaction",
			name: "compaction",
			seq: trace.seq,
			started_at: Date.now(),
			ended_at: Date.now(),
			status: "ok",
			input_tokens: usage.input,
			output_tokens: usage.output,
			cost: usage.cost?.total,
			attrs: { reason: event.reason, tokens_before: e.tokensBefore, will_retry: event.willRetry },
		});
	});

	pi.on("agent_settled", async (event) => {
		if (!trace) return;
		endTrace(event.aborted ? "aborted" : trace.lastStop === "error" ? "error" : "ok");
		await flush();
	});

	pi.on("session_shutdown", async () => {
		endTrace("aborted");
		await flush();
	});

	pi.registerCommand("trace", {
		description: "tracelite: show the last run, or rate it: /trace good|bad [note] [#label]",
		handler: async (args: string, ctx) => {
			const id = lastTraceId ?? trace?.id;
			if (!id) return ctx.ui.notify("tracelite: no run recorded yet in this session", "warning");
			const url = `${BASE}/trace/${encodeURIComponent(id)}`;
			const [word, ...rest] = (args ?? "").trim().split(/\s+/).filter(Boolean);
			const verdict = word === "good" || word === "pass" ? "pass" : word === "bad" || word === "fail" ? "fail" : undefined;
			if (!verdict) return ctx.ui.notify(`tracelite: ${url}`, "info");
			const labels = rest.filter((w) => w.startsWith("#")).map((w) => w.slice(1));
			const note = rest.filter((w) => !w.startsWith("#")).join(" ");
			await flush();
			try {
				const res = await fetch(`${BASE}/api/annotations`, {
					method: "POST",
					headers: { "content-type": "application/json" },
					body: JSON.stringify({ trace_id: id, verdict, note, labels, source: "pi" }),
					signal: AbortSignal.timeout(5_000),
				});
				await res.body?.cancel();
				if (!res.ok) throw new Error(`HTTP ${res.status}`);
				ctx.ui.notify(`tracelite: marked ${verdict} → ${url}`, "info");
			} catch (err) {
				ctx.ui.notify(`tracelite: could not reach ${BASE} (${err instanceof Error ? err.message : err})`, "error");
			}
		},
	});
}
