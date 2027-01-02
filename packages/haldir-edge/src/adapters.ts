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
 * Note: to keep downstream body streams intact for Express/Fastify handlers, this adapter inspects
 * method, URI, and headers only (use `edge.handle` / `withFetchHandler` for full body + DLP scanning).
 */
export function withNodeMiddleware(
  edge: HaldirEdgeInstance,
): (req: NodeIncomingMessageLike, res: NodeServerResponseLike, next: () => void) => void {
  return (req, res, next) => {
    void (async () => {
      const rawHost =
        typeof req.headers.host === "string" && req.headers.host.trim() ? req.headers.host.trim() : "localhost";
      const rawUrl = req.url ?? "/";
      let targetUrl: string;
      if (/^https?:\/\//i.test(rawUrl)) {
        targetUrl = rawUrl;
      } else {
        const normalizedPath = rawUrl.startsWith("/") ? rawUrl : `/${rawUrl}`;
        try {
          targetUrl = new URL(normalizedPath, `http://${rawHost}`).toString();
        } catch {
          targetUrl = new URL(normalizedPath, "http://localhost").toString();
        }
      }
      const headers = new Headers();
      for (const [k, v] of Object.entries(req.headers)) {
        if (Array.isArray(v)) {
          for (const item of v) headers.append(k, item);
        } else if (typeof v === "string") {
          headers.set(k, v);
        }
      }
      const webReq = new Request(targetUrl, {
        method: req.method ?? "GET",
        headers,
      });
      const { decision, response } = await edge.inspectAndRender(webReq, req.socket?.remoteAddress);
      if (!response) {
        for (const [k, v] of decision.headers) {
          if (k.toLowerCase() === "link" && res.getHeader) {
            const existing = res.getHeader(k);
            if (Array.isArray(existing)) {
              res.setHeader(k, [...existing.map(String), v]);
            } else if (typeof existing === "string" && existing.length > 0) {
              res.setHeader(k, [existing, v]);
            } else {
              res.setHeader(k, v);
            }
          } else {
            res.setHeader(k, v);
          }
        }
        next();
        return;
      }
      res.statusCode = response.status;
      response.headers.forEach((value, key) => res.setHeader(key, value));
      const body = new Uint8Array(await response.arrayBuffer());
      res.end(body);
    })().catch((err) => {
      edge.reportError(err);
      next();
    });
  };
}
