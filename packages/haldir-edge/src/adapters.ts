import type { EdgeExecutionContext, HaldirEdgeInstance } from "./types.js";

/** Wraps any Web Standard `(request, ctx?) => Response` handler (Bun, Deno, Hono, Elysia, Vercel Edge). */
export function withFetchHandler(
  edge: HaldirEdgeInstance,
  handler: (request: Request, ctx?: EdgeExecutionContext) => Promise<Response> | Response,
): (request: Request, ctx?: EdgeExecutionContext) => Promise<Response> {
  return (request: Request, ctx?: EdgeExecutionContext) =>
    edge.handle(request, (req) => handler(req, ctx), ctx);
}

/** Wraps a Cloudflare Workers module `{ fetch(request, env, ctx) }` handler. */
export function withCloudflareWorker<Env = unknown>(
  edge: HaldirEdgeInstance,
  worker: { fetch(request: Request, env: Env, ctx: EdgeExecutionContext): Promise<Response> | Response },
): { fetch(request: Request, env: Env, ctx: EdgeExecutionContext): Promise<Response> } {
  return {
    fetch(request: Request, env: Env, ctx: EdgeExecutionContext): Promise<Response> {
      return edge.handle(request, (req) => worker.fetch(req, env, ctx), ctx);
    },
  };
}

/** Wraps Next.js / Vercel Edge middleware (`nextResponseNext()` supplies the pass-through `Response`). */
export function withNextMiddleware(
  edge: HaldirEdgeInstance,
  nextResponseNext: (request: Request) => Promise<Response> | Response,
): (request: Request, event?: EdgeExecutionContext) => Promise<Response> {
  return (request: Request, event?: EdgeExecutionContext) =>
    edge.handle(request, nextResponseNext, event);
}

export interface NodeIncomingMessageLike {
  method?: string;
  url?: string;
  headers: Record<string, string | string[] | undefined>;
  socket?: { remoteAddress?: string };
}

export interface NodeServerResponseLike {
  statusCode: number;
  setHeader(name: string, value: string | string[]): void;
  getHeader?(name: string): unknown;
  end(chunk?: string | Uint8Array): void;
}

/**
 * Node.js `http` / Express / Connect middleware adapter.
 * Uses `req.socket.remoteAddress` as the trusted fallback peer IP when `clientIpHeader` is unset.
 */
export function withNodeMiddleware(
  edge: HaldirEdgeInstance,
): (req: NodeIncomingMessageLike, res: NodeServerResponseLike, next: () => void) => void {
  return (req, res, next) => {
    void (async () => {
      const host = typeof req.headers.host === "string" ? req.headers.host : "localhost";
      const path = req.url ?? "/";
      const headers = new Headers();
      for (const [k, v] of Object.entries(req.headers)) {
        if (Array.isArray(v)) {
          for (const item of v) headers.append(k, item);
        } else if (typeof v === "string") {
          headers.set(k, v);
        }
      }
      const webReq = new Request(`http://${host}${path}`, {
        method: req.method ?? "GET",
        headers,
      });
      const decision = await edge.inspectRaw(webReq, req.socket?.remoteAddress);
      if (decision.decision === "allow") {
        for (const [k, v] of decision.headers) {
          res.setHeader(k, v);
        }
        next();
        return;
      }
      const finalResp =
        decision.decision === "tarpit" && decision.body === null
          ? await edge.handle(webReq, () => new Response(null, { status: 204 }), undefined, req.socket?.remoteAddress)
          : new Response(decision.body ?? "", { status: decision.status, headers: decision.headers });
      res.statusCode = finalResp.status;
      finalResp.headers.forEach((value, key) => res.setHeader(key, value));
      const body = new Uint8Array(await finalResp.arrayBuffer());
      res.end(body);
    })().catch(() => {
      next();
    });
  };
}
