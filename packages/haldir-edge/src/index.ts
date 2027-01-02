import initWasm, { HaldirWasmEngine, initSync } from "../wasm/haldir_wasm.js";
import { MemoryBanStore, canonicalizeIp, stripIpPortAndBrackets } from "./ban-store.js";
import type {
  BanVerdict,
  EdgeDlpFinding,
  EdgeExecutionContext,
  EdgeHttpResponse,
  EdgeInspectAndRenderResult,
  EdgeInspectResult,
  HaldirEdgeInstance,
  HaldirEdgeOptions,
  WasmInitSource,
} from "./types.js";

export * from "./types.js";
export * from "./ban-store.js";
export * from "./adapters.js";

const DEFAULT_DLP_MAX_BYTES = 65_536;
const MAX_REQUEST_BODY_SCAN_BYTES = 8_192;

let wasmInitialized = false;

async function ensureWasmInitialized(source?: WasmInitSource): Promise<void> {
  if (wasmInitialized) return;
  if (source !== undefined) {
    if (source instanceof WebAssembly.Module || ArrayBuffer.isView(source) || source instanceof ArrayBuffer) {
      initSync({ module: source });
    } else {
      await initWasm({ module_or_path: source });
    }
    wasmInitialized = true;
    return;
  }
  const proc = (globalThis as { process?: { versions?: { node?: string } } }).process;
  if (proc?.versions?.node) {
    const fsSpecifier = "node:" + "fs/promises";
    const fsMod = (await import(/* @vite-ignore */ fsSpecifier)) as {
      readFile: (path: URL) => Promise<Uint8Array>;
    };
    const wasmBytes = await fsMod.readFile(new URL("../wasm/haldir_wasm_bg.wasm", import.meta.url));
    initSync({ module: wasmBytes });
    wasmInitialized = true;
    return;
  }
  await initWasm();
  wasmInitialized = true;
}

/**
 * Creates a Web Standard `@haldir/edge` instance backed by the compiled `haldir-core` WASM engine.
 */
export async function createHaldirEdge(options: HaldirEdgeOptions): Promise<HaldirEdgeInstance> {
  if (options.clientIpHeader) {
    const normalizedHeader = options.clientIpHeader.trim().toLowerCase();
    if (normalizedHeader === "x-forwarded-for" || normalizedHeader === "forwarded") {
      throw new Error(
        `Unsafe clientIpHeader "${options.clientIpHeader}": X-Forwarded-For / Forwarded can be spoofed by clients. Use a single-hop trusted header (e.g. "cf-connecting-ip", "x-real-ip") or a custom getClientIp extractor.`,
      );
    }
  }
  await ensureWasmInitialized(options.wasmModule);
  const engine = new HaldirWasmEngine(JSON.stringify(options.config));
  const banStore = options.banStore ?? new MemoryBanStore(options.config.maxTrackedIps ?? 4_096);
  const dlpEnabled = Boolean(options.config.dlpEnabled);
  const dlpMaxScanBytes = options.config.dlpMaxScanBytes ?? DEFAULT_DLP_MAX_BYTES;

  const schedule = (ctx: EdgeExecutionContext | undefined, work: Promise<unknown> | void): void => {
    if (!work) return;
    const safe = Promise.resolve(work).catch((err) => options.onError?.(err));
    if (ctx?.waitUntil) {
      ctx.waitUntil(safe);
    }
  };

  const resolveIp = (request: Request, fallbackClientIp?: string): string | null => {
    if (options.getClientIp) {
      const extracted = extractSafeIp(options.getClientIp(request));
      if (extracted) return extracted;
    }
    if (options.clientIpHeader) {
      const raw = request.headers.get(options.clientIpHeader);
      if (raw) {
        const extracted = extractSafeIp(raw.split(",")[0]);
        if (extracted) return extracted;
      }
    }
    const fallback = extractSafeIp(fallbackClientIp);
    if (fallback) return fallback;
    return null;
  };

  const buildRequestJson = async (
    request: Request,
    clientIp: string | null,
    alreadyBanned: BanVerdict | null,
  ): Promise<string> => {
    const url = new URL(request.url);
    const uri = `${url.pathname}${url.search}`;
    const headers: Array<[string, string]> = [];
    request.headers.forEach((value, key) => headers.push([key, value]));
    let body: string | null = null;
    if (
      (options.config.wafEnabled !== false || options.config.beaconEnabled) &&
      request.body &&
      !["GET", "HEAD", "OPTIONS"].includes(request.method.toUpperCase())
    ) {
      const ct = request.headers.get("content-type") ?? "";
      if (!isLikelyBinaryContentType(ct)) {
        try {
          const bytes = await readBoundedBytes(request.clone(), MAX_REQUEST_BODY_SCAN_BYTES);
          body = new TextDecoder().decode(bytes);
        } catch {
          body = null;
        }
      }
    }
    return JSON.stringify({
      clientIp,
      method: request.method,
      uri,
      headers,
      body,
      alreadyBanned,
    });
  };

  const evaluateRequest = async (
    request: Request,
    fallbackClientIp?: string,
    ctx?: EdgeExecutionContext,
  ): Promise<{ decision: EdgeInspectResult; reqJson: string; nowMs: number }> => {
    const nowMs = Date.now();
    const clientIp = resolveIp(request, fallbackClientIp);
    let banned: BanVerdict | null = null;
    if (clientIp !== null) {
      try {
        banned = await banStore.check(clientIp, nowMs);
      } catch (err) {
        options.onError?.(err);
      }
    }
    const reqJson = await buildRequestJson(request, clientIp, banned);
    const rawOut = engine.inspectRequest(reqJson, nowMs);
    const decision = JSON.parse(rawOut) as EdgeInspectResult;
    if (decision.banAction && clientIp !== null) {
      const { target, verdict, ttlSecs } = decision.banAction;
      schedule(ctx, Promise.resolve().then(() => banStore.put(target, verdict, ttlSecs, nowMs)));
    }
    if (decision.behaviorKvLine && options.onBehaviorKv) {
      schedule(ctx, options.onBehaviorKv(decision.behaviorKvLine));
    }
    return { decision, reqJson, nowMs };
  };

  const inspectRaw = async (
    request: Request,
    fallbackClientIp?: string,
    ctx?: EdgeExecutionContext,
  ): Promise<EdgeInspectResult> => {
    const { decision } = await evaluateRequest(request, fallbackClientIp, ctx);
    return decision;
  };

  const inspectAndRender = async (
    request: Request,
    fallbackClientIp?: string,
    ctx?: EdgeExecutionContext,
  ): Promise<EdgeInspectAndRenderResult> => {
    const { decision, reqJson, nowMs } = await evaluateRequest(request, fallbackClientIp, ctx);
    if (decision.decision === "respond" || decision.decision === "bad_request" || decision.decision === "block") {
      const noBodyStatus = decision.status === 204 || decision.status === 205 || decision.status === 304;
      return {
        decision,
        response: new Response(noBodyStatus ? null : (decision.body ?? ""), {
          status: decision.status,
          headers: decision.headers,
        }),
      };
    }
    if (decision.decision === "tarpit") {
      if (decision.body !== null) {
        return {
          decision,
          response: new Response(decision.body, {
            status: decision.status,
            headers: decision.headers,
          }),
        };
      }
      const tarpitRaw = engine.renderTarpit(reqJson, nowMs);
      const tarpit = JSON.parse(tarpitRaw) as EdgeHttpResponse;
      return {
        decision,
        response: new Response(tarpit.body, {
          status: tarpit.status,
          headers: tarpit.headers,
        }),
      };
    }
    return { decision, response: null };
  };

  const handle = async (
    request: Request,
    upstream: (request: Request) => Promise<Response> | Response,
    ctx?: EdgeExecutionContext,
    fallbackClientIp?: string,
  ): Promise<Response> => {
    const { decision, response } = await inspectAndRender(request, fallbackClientIp, ctx);
    if (response) return response;

    const upstreamResp = await upstream(request);
    const contentType = upstreamResp.headers.get("content-type") ?? "";
    if (dlpEnabled && upstreamResp.body && !isLikelyBinaryContentType(contentType)) {
      try {
        const prefixBytes = await readBoundedBytes(upstreamResp.clone(), dlpMaxScanBytes);
        const dlpRaw = engine.scanResponseDlp(contentType, prefixBytes);
        if (dlpRaw) {
          const finding = JSON.parse(dlpRaw) as EdgeDlpFinding;
          if (options.onDlpFinding) {
            schedule(ctx, options.onDlpFinding(finding, request));
          }
          if (finding.block) {
            await upstreamResp.body.cancel().catch(() => {});
            return new Response(null, {
              status: 502,
              headers: { "cache-control": "no-store" },
            });
          }
        }
      } catch (err) {
        options.onError?.(err);
      }
    }

    if (decision.headers.length === 0) {
      return upstreamResp;
    }
    const mergedHeaders = new Headers(upstreamResp.headers);
    for (const [k, v] of decision.headers) {
      if (k.toLowerCase() === "link") {
        mergedHeaders.append(k, v);
      } else if (!mergedHeaders.has(k)) {
        mergedHeaders.set(k, v);
      }
    }
    return new Response(upstreamResp.body, {
      status: upstreamResp.status,
      statusText: upstreamResp.statusText,
      headers: mergedHeaders,
    });
  };

  return {
    handle,
    inspectRaw,
    inspectAndRender,
    reportError: (error: unknown) => {
      options.onError?.(error);
    },
    free: () => engine.free(),
  };
}

function extractSafeIp(raw: string | undefined): string | null {
  if (!raw) return null;
  const stripped = stripIpPortAndBrackets(raw.trim());
  if (!isSafeIpToken(stripped)) return null;
  return canonicalizeIp(stripped);
}

function isSafeIpToken(raw: string): boolean {
  return raw.length > 0 && raw.length <= 64 && /^[0-9a-fA-F:.]+$/.test(raw.trim());
}

function isLikelyBinaryContentType(contentType: string): boolean {
  const ct = contentType.split(";")[0]?.trim().toLowerCase() ?? "";
  if (ct === "image/svg+xml") return false;
  return (
    ct === "text/event-stream" ||
    ct.startsWith("image/") ||
    ct.startsWith("video/") ||
    ct.startsWith("audio/") ||
    ct.startsWith("font/") ||
    ct.startsWith("application/octet-stream") ||
    ct.startsWith("application/wasm") ||
    ct.startsWith("application/pdf") ||
    ct.startsWith("application/zip") ||
    ct.startsWith("application/gzip") ||
    ct.startsWith("application/x-gzip") ||
    ct.startsWith("application/zstd")
  );
}

async function readBoundedBytes(msg: { body: ReadableStream<Uint8Array> | null }, maxBytes: number): Promise<Uint8Array> {
  if (!msg.body) return new Uint8Array(0);
  const reader = msg.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (total < maxBytes) {
      const { done, value } = await reader.read();
      if (done || !value) break;
      const take = Math.min(value.byteLength, maxBytes - total);
      chunks.push(take === value.byteLength ? value : value.subarray(0, take));
      total += take;
      if (total >= maxBytes) break;
    }
  } finally {
    // Do NOT await reader.cancel() on a tee()'d clone branch: per WHATWG Streams,
    // cancel() on one tee branch waits for the other branch to also cancel, which would
    // deadlock on responses > maxBytes. Fire-and-forget synchronously sets canceled2=true
    // so tee stops buffering branch2 immediately and cancels the source once branch1 cancels.
    void reader.cancel().catch(() => {});
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}
