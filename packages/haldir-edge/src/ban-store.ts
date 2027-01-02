import type { BanStore, BanVerdict } from "./types.js";

interface BanEntry {
  verdict: BanVerdict;
  expiresAtMs: number;
}

/** Bounded LRU in-isolate BanStore (zero external dependencies). */
export class MemoryBanStore implements BanStore {
  private readonly maxEntries: number;
  private readonly entries = new Map<string, BanEntry>();

  constructor(maxEntries = 4_096) {
    this.maxEntries = Math.max(1, Math.min(maxEntries, 65_536));
  }

  check(ip: string, nowMs: number): BanVerdict | null {
    const key = canonicalizeIp(ip);
    const entry = this.entries.get(key);
    if (!entry) return null;
    if (entry.expiresAtMs <= nowMs) {
      this.entries.delete(key);
      return null;
    }
    this.entries.delete(key);
    this.entries.set(key, entry);
    return entry.verdict;
  }

  put(ip: string, verdict: BanVerdict, ttlSecs: number, nowMs: number): void {
    const key = canonicalizeIp(ip);
    const expiresAtMs = nowMs + Math.max(1, ttlSecs) * 1000;
    const prev = this.entries.get(key);
    if (prev) {
      const merged: BanVerdict = prev.verdict === "drop" || verdict === "drop" ? "drop" : "tarpit";
      this.entries.delete(key);
      this.entries.set(key, { verdict: merged, expiresAtMs: Math.max(prev.expiresAtMs, expiresAtMs) });
      return;
    }
    if (this.entries.size >= this.maxEntries) {
      const oldest = this.entries.keys().next().value;
      if (oldest !== undefined) this.entries.delete(oldest);
    }
    this.entries.set(key, { verdict, expiresAtMs });
  }
}

export interface CloudflareKvLike {
  get(key: string): Promise<string | null>;
  put(key: string, value: string, options?: { expirationTtl?: number }): Promise<void>;
}

/** Cloudflare Workers KV BanStore adapter. */
export class CloudflareKvBanStore implements BanStore {
  private readonly kv: CloudflareKvLike;
  private readonly prefix: string;

  constructor(kv: CloudflareKvLike, prefix = "haldir:ban:") {
    this.kv = kv;
    this.prefix = prefix;
  }

  async check(ip: string): Promise<BanVerdict | null> {
    const raw = await this.kv.get(`${this.prefix}${canonicalizeIp(ip)}`);
    return raw === "drop" || raw === "tarpit" ? raw : null;
  }

  async put(ip: string, verdict: BanVerdict, ttlSecs: number): Promise<void> {
    await this.kv.put(`${this.prefix}${canonicalizeIp(ip)}`, verdict, {
      expirationTtl: Math.max(60, Math.floor(ttlSecs)),
    });
  }
}

export interface CloudflareDoStubLike {
  fetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response>;
}

/** Cloudflare Durable Object BanStore adapter for strongly consistent edge bans. */
export class CloudflareDoBanStore implements BanStore {
  private readonly stub: CloudflareDoStubLike;

  constructor(stub: CloudflareDoStubLike) {
    this.stub = stub;
  }

  async check(ip: string): Promise<BanVerdict | null> {
    const res = await this.stub.fetch(`https://haldir-ban-do/check?ip=${encodeURIComponent(canonicalizeIp(ip))}`);
    if (!res.ok) return null;
    const text = (await res.text()).trim();
    return text === "drop" || text === "tarpit" ? text : null;
  }

  async put(ip: string, verdict: BanVerdict, ttlSecs: number): Promise<void> {
    await this.stub.fetch("https://haldir-ban-do/put", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ ip: canonicalizeIp(ip), verdict, ttlSecs }),
    });
  }
}

export interface EdlSyncOptions {
  feedUrl: string;
  token?: string;
  refreshIntervalMs?: number;
  timeoutMs?: number;
  localStore?: BanStore;
  onError?: (error: unknown) => void;
}

interface CidrV4 {
  network: number;
  mask: number;
}

interface CidrV6 {
  network: bigint;
  mask: bigint;
}

/**
 * BanStore that periodically pulls Haldir's authenticated EDL feed (`/_haldir/admin/blocklist.txt`)
 * using `ETag`/`304 Not Modified`, preserving the last-good snapshot on any network fault.
 */
export class EdlSyncBanStore implements BanStore {
  private readonly opts: Required<Pick<EdlSyncOptions, "feedUrl" | "refreshIntervalMs" | "timeoutMs">> &
    Pick<EdlSyncOptions, "token" | "onError">;
  private readonly local: BanStore;
  private etag: string | null = null;
  private exactIps = new Set<string>();
  private v4Cidrs: CidrV4[] = [];
  private v6Cidrs: CidrV6[] = [];
  private lastSyncMs = 0;
  private inFlight: Promise<void> | null = null;

  constructor(options: EdlSyncOptions) {
    this.opts = {
      feedUrl: options.feedUrl,
      token: options.token,
      refreshIntervalMs: Math.max(1_000, options.refreshIntervalMs ?? 60_000),
      timeoutMs: Math.max(500, options.timeoutMs ?? 5_000),
      onError: options.onError,
    };
    this.local = options.localStore ?? new MemoryBanStore(4_096);
  }

  async check(ip: string, nowMs: number): Promise<BanVerdict | null> {
    if (nowMs - this.lastSyncMs >= this.opts.refreshIntervalMs && !this.inFlight) {
      void this.syncNow();
    }
    const canon = canonicalizeIp(ip);
    if (this.exactIps.has(canon) || this.matchesCidr(canon)) {
      return "drop";
    }
    return this.local.check(canon, nowMs);
  }

  async put(ip: string, verdict: BanVerdict, ttlSecs: number, nowMs: number): Promise<void> {
    await this.local.put(canonicalizeIp(ip), verdict, ttlSecs, nowMs);
  }

  syncNow(): Promise<void> {
    if (this.inFlight) return this.inFlight;
    const run = this.doSync().finally(() => {
      this.inFlight = null;
    });
    this.inFlight = run;
    return run;
  }

  private async doSync(): Promise<void> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.opts.timeoutMs);
    try {
      const headers: Record<string, string> = {};
      if (this.opts.token) headers["authorization"] = `Bearer ${this.opts.token}`;
      if (this.etag) headers["if-none-match"] = this.etag;
      const resp = await fetch(this.opts.feedUrl, { headers, signal: controller.signal });
      if (resp.status === 304) {
        this.lastSyncMs = Date.now();
        return;
      }
      if (!resp.ok) {
        throw new Error(`EDL feed returned HTTP ${resp.status}`);
      }
      const text = await resp.text();
      this.applySnapshot(text, resp.headers.get("etag"));
      this.lastSyncMs = Date.now();
    } catch (err) {
      this.lastSyncMs = Date.now();
      this.opts.onError?.(err);
    } finally {
      clearTimeout(timer);
    }
  }

  private applySnapshot(body: string, etag: string | null): void {
    const exact = new Set<string>();
    const v4: CidrV4[] = [];
    const v6: CidrV6[] = [];
    for (const rawLine of body.split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line || line.startsWith("#")) continue;
      if (line.includes("/")) {
        const parsedV4 = parseCidrV4(line);
        if (parsedV4) {
          v4.push(parsedV4);
          continue;
        }
        const parsedV6 = parseCidrV6(line);
        if (parsedV6) v6.push(parsedV6);
      } else {
        exact.add(canonicalizeIp(line));
      }
    }
    this.exactIps = exact;
    this.v4Cidrs = v4;
    this.v6Cidrs = v6;
    this.etag = etag;
  }

  private matchesCidr(ip: string): boolean {
    const v4Num = parseIpv4(ip);
    if (v4Num !== null) {
      if (this.v4Cidrs.some((c) => ((v4Num & c.mask) >>> 0) === c.network)) {
        return true;
      }
      if (this.v6Cidrs.length > 0) {
        const mappedV6 = (0xffffn << 32n) | BigInt(v4Num);
        return this.v6Cidrs.some((c) => (mappedV6 & c.mask) === c.network);
      }
      return false;
    }
    const v6Num = parseIpv6(ip);
    if (v6Num !== null) {
      return this.v6Cidrs.some((c) => (v6Num & c.mask) === c.network);
    }
    return false;
  }
}

export function canonicalizeIp(raw: string): string {
  const stripped = stripIpPortAndBrackets(raw.trim()).toLowerCase();
  const v4 = parseIpv4(stripped);
  if (v4 !== null) {
    return formatIpv4(v4);
  }
  const v6 = parseIpv6(stripped);
  if (v6 !== null) {
    if ((v6 >> 32n) === 0xffffn) {
      return formatIpv4(Number(v6 & 0xffffffffn));
    }
    return formatIpv6(v6);
  }
  return stripped;
}

export function stripIpPortAndBrackets(raw: string): string {
  if (raw.startsWith("[")) {
    const end = raw.indexOf("]");
    if (end > 1) return raw.slice(1, end);
  }
  const firstColon = raw.indexOf(":");
  const lastColon = raw.lastIndexOf(":");
  if (firstColon > 0 && firstColon === lastColon) {
    const host = raw.slice(0, firstColon);
    const port = raw.slice(firstColon + 1);
    if (/^\d{1,5}$/.test(port) && parseIpv4(host) !== null) {
      return host;
    }
  }
  return raw;
}

function formatIpv4(ip: number): string {
  return `${(ip >>> 24) & 255}.${(ip >>> 16) & 255}.${(ip >>> 8) & 255}.${ip & 255}`;
}

function formatIpv6(ip: bigint): string {
  const groups: number[] = [];
  for (let shift = 112n; shift >= 0n; shift -= 16n) {
    groups.push(Number((ip >> shift) & 0xffffn));
  }
  let bestStart = -1;
  let bestLen = 0;
  let curStart = -1;
  let curLen = 0;
  for (let i = 0; i < 8; i++) {
    if (groups[i] === 0) {
      if (curStart === -1) curStart = i;
      curLen += 1;
      if (curLen > bestLen) {
        bestStart = curStart;
        bestLen = curLen;
      }
    } else {
      curStart = -1;
      curLen = 0;
    }
  }
  if (bestLen < 2) {
    return groups.map((g) => g.toString(16)).join(":");
  }
  const left = groups.slice(0, bestStart).map((g) => g.toString(16)).join(":");
  const right = groups.slice(bestStart + bestLen).map((g) => g.toString(16)).join(":");
  return `${left}::${right}`;
}

function parseIpv4(ip: string): number | null {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  let out = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const n = Number(part);
    if (n < 0 || n > 255) return null;
    out = ((out << 8) | n) >>> 0;
  }
  return out;
}

function parseCidrV4(cidr: string): CidrV4 | null {
  const [addr, prefixStr] = cidr.split("/");
  if (!addr || !prefixStr) return null;
  const ip = parseIpv4(addr);
  const prefix = Number(prefixStr);
  if (ip === null || !Number.isInteger(prefix) || prefix < 0 || prefix > 32) return null;
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  return { network: (ip & mask) >>> 0, mask };
}

function parseIpv6(ip: string): bigint | null {
  if (!ip.includes(":")) return null;
  let normalized = ip;
  const lastColon = ip.lastIndexOf(":");
  const tail = ip.slice(lastColon + 1);
  if (tail.includes(".")) {
    const embeddedV4 = parseIpv4(tail);
    if (embeddedV4 === null) return null;
    const hi = ((embeddedV4 >>> 16) & 0xffff).toString(16);
    const lo = (embeddedV4 & 0xffff).toString(16);
    normalized = `${ip.slice(0, lastColon + 1)}${hi}:${lo}`;
  }
  const sides = normalized.split("::");
  if (sides.length > 2) return null;
  const left = sides[0] ? sides[0].split(":") : [];
  const right = sides[1] ? sides[1].split(":") : [];
  const missing = 8 - (left.length + right.length);
  if ((sides.length === 1 && missing !== 0) || (sides.length === 2 && missing < 0)) return null;
  const groups = [...left, ...Array<string>(missing).fill("0"), ...right];
  if (groups.length !== 8) return null;
  let out = 0n;
  for (const g of groups) {
    if (!/^[0-9a-f]{1,4}$/i.test(g)) return null;
    out = (out << 16n) | BigInt(parseInt(g, 16));
  }
  return out;
}

function parseCidrV6(cidr: string): CidrV6 | null {
  const [addr, prefixStr] = cidr.split("/");
  if (!addr || !prefixStr) return null;
  const ip = parseIpv6(addr);
  const prefix = Number(prefixStr);
  if (ip === null || !Number.isInteger(prefix) || prefix < 0 || prefix > 128) return null;
  const allOnes = (1n << 128n) - 1n;
  const mask = prefix === 0 ? 0n : (allOnes << BigInt(128 - prefix)) & allOnes;
  return { network: ip & mask, mask };
}
