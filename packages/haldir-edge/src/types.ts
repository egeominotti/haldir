export type WafMode = "detect" | "tarpit" | "block";
export type MazeTemplate = "enterprise" | "admin" | "openapi" | "graphql" | "wordpress";
export type TarpitSinkMode = "off" | "stealth" | "tetris" | "adaptive";
export type BanVerdict = "tarpit" | "drop";
export type BeaconActionMode = "observe" | "tarpit_on_canary" | "tarpit_on_automation";

export interface HaldirEdgeConfig {
  nodeSecretHex: string;
  canarySecretHex: string;
  allowedOrigin?: string;
  allowlistCidrs?: string[];
  shadowMode?: boolean;
  wpUsersDecoy?: boolean;
  exploitTraps?: boolean;
  injectWebCanaries?: boolean;
  baitPathPrefix?: string;
  wafEnabled?: boolean;
  wafMode?: WafMode;
  wafRateLimitRpm?: number;
  wafScriptProbeThreshold?: number;
  wafLoginMaxAttempts?: number;
  wafExcludePaths?: string[];
  mazeTemplate?: MazeTemplate;
  tarpitSink?: TarpitSinkMode;
  banTtlSecs?: number;
  maxTrackedIps?: number;
  dlpEnabled?: boolean;
  dlpBlock?: boolean;
  dlpMaxScanBytes?: number;
  behaviorKvEnabled?: boolean;
  beaconEnabled?: boolean;
  beaconPathPrefix?: string;
  beaconAction?: BeaconActionMode;
  aiGuardEnabled?: boolean;
  aiGuardPaths?: string[];
}

export interface EdgeBanAction {
  target: string;
  verdict: BanVerdict;
  ttlSecs: number;
}

export interface EdgeInspectResult {
  decision: "allow" | "respond" | "tarpit" | "block" | "bad_request";
  status: number;
  headers: Array<[string, string]>;
  body: string | null;
  reason: string;
  banAction: EdgeBanAction | null;
  behaviorKvLine: string | null;
}

export interface EdgeHttpResponse {
  status: number;
  headers: Array<[string, string]>;
  body: string;
  sinkStage: string | null;
}

export interface EdgeDlpFinding {
  kind: string;
  mode: "block" | "detect";
  block: boolean;
}

export interface EdgeInspectAndRenderResult {
  decision: EdgeInspectResult;
  response: Response | null;
}

export interface BanStore {
  check(ip: string, nowMs: number): Promise<BanVerdict | null> | BanVerdict | null;
  put(ip: string, verdict: BanVerdict, ttlSecs: number, nowMs: number): Promise<void> | void;
}

export interface EdgeExecutionContext {
  waitUntil?(promise: Promise<unknown>): void;
}

export type WasmInitSource = BufferSource | WebAssembly.Module | Response | URL | string;

export interface HaldirEdgeOptions {
  config: HaldirEdgeConfig;
  /**
   * Explicit single-hop trusted header carrying the real client IP (e.g. "cf-connecting-ip", "x-real-ip").
   * Rejects spoofable multi-hop headers ("x-forwarded-for", "forwarded") fail-closed — use `getClientIp`
   * when parsing from the trusted right edge of a proxy chain.
   */
  clientIpHeader?: string;
  /** Custom client IP extractor when running behind custom proxies or sockets. */
  getClientIp?: (request: Request) => string | undefined;
  /** Precompiled WebAssembly.Module or bytes (required on Cloudflare Workers / Vercel Edge without fs). */
  wasmModule?: WasmInitSource;
  /** Pluggable ban store (defaults to bounded in-isolate MemoryBanStore). */
  banStore?: BanStore;
  /** Callback receiving zero-PII v1 Action|Reaction behavioral KV lines when behaviorKvEnabled is true. */
  onBehaviorKv?: (line: string) => void | Promise<void>;
  /** Callback invoked on fail-open BanStore / EDL / runtime errors. */
  onError?: (error: unknown) => void;
  /** Callback invoked when Response DLP detects a leak. */
  onDlpFinding?: (finding: EdgeDlpFinding, request: Request) => void | Promise<void>;
}

export interface HaldirEdgeInstance {
  handle(
    request: Request,
    upstream: (request: Request) => Promise<Response> | Response,
    ctx?: EdgeExecutionContext,
    fallbackClientIp?: string,
  ): Promise<Response>;
  inspectRaw(request: Request, fallbackClientIp?: string, ctx?: EdgeExecutionContext): Promise<EdgeInspectResult>;
  inspectAndRender(
    request: Request,
    fallbackClientIp?: string,
    ctx?: EdgeExecutionContext,
  ): Promise<EdgeInspectAndRenderResult>;
  reportError(error: unknown): void;
  free(): void;
}
