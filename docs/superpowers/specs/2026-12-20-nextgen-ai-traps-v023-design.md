# Next-Gen Anti-AI Traps Design (`v0.2.3`)

## Intent & Why

Modern autonomous AI recon agents, headless computer-use browsers, and agentic pentest loops frequently bypass passive HTML-comment traps by inspecting frontend source maps, JSON-LD metadata, OpenAPI/GraphQL introspection schemas, and multi-step MCP resources/tools, or by detecting generic honeypot templates that do not match the protected site. This release adds three strictly passive, zero-FP deception surfaces inside Haldir's existing Sans-IO core and lock-free `ArcSwap` HTTP architecture with near-zero overhead on legitimate traffic.

## Goals, Non-Goals & Anti-Goals

- **Goals:**
  1. **SourceMap, JS Bundle & JSON-LD Canaries**: Serve realistic synthetic SourceMap v3 decoys on common recon paths (`/_next/static/chunks/app.js.map`, `/static/js/main.chunk.js.map`, `/assets/app.js.map`) containing live registered `AKIA`, `BearerToken`, and stateless route canaries; embed a precomputed non-URL `<script type="application/ld+json">` API-key credential block inside `CachedWebBait`.
  2. **OpenAPI / GraphQL Introspection & Stateful Multi-Step MCP Traps**: Serve synthetic `/openapi.json`, `/swagger.json`, and `/graphql` (`GET` and `POST` `__schema` introspection) decoys on standalone/`:8080` and inline upstream `404` fallback; upgrade `/mcp` + `/sse` with a bounded Sans-IO multi-step state machine supporting `tools/list`, `tools/call` (5 chained tools), `resources/list`, `resources/read`, `prompts/list`, and `prompts/get` emitting live registered `AKIA`/`BearerToken`/`ApiKey` canaries.
  3. **Auto-Camouflage Maze**: Opt-in `[http] auto_camouflage = true` (plus optional `camouflage_probe_url`) that asynchronously samples the upstream site's `<title>`, `lang`, `<body>` class, same-origin stylesheets, top-level URL prefixes, and `Server` header at startup and `SIGHUP`, atomically swapping `ArcSwap<CognitiveTarpit>` while failing open to `maze_template` if unreachable.
- **Non-Goals:** Outbound active defense, DNS listeners, DB protocol honeypots, or LLM-dependent generation.
- **Anti-Goals:**
  - Never inject `//# sourceMappingURL=` into real JS bundles (would trip real developers opening Chrome DevTools).
  - Never put clickable/crawlable URLs inside JSON-LD (would risk Googlebot crawling a canary).
  - Never override real upstream `200 OK` `/openapi.json`, `/graphql`, or `.js.map` responses in inline mode.
  - Never block or fail daemon startup if the auto-camouflage probe cannot reach upstream.

## Constraints

- `AGENTS.md`: Zero mocks (`mockall`/`mockito`/`wiremock`); every `crates/**/src/**/*.rs` file `<= 300` lines; `haldir-core` 100% pure Sans-IO; `unsafe_code = "forbid"`; non-test `deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)`; single `SafeDeceptionPayload(` constructor in `sanitizer.rs`; zero `ring`; never weaken TLA+/Kani/DST.
- Every generated decoy body (SourceMap, JSON-LD, OpenAPI, GraphQL, MCP, camouflaged maze) passes through `PassiveOnlySanitizer::sanitize`.
- Auto-camouflage probe uses `reqwest::redirect::Policy::none()`, `3s` timeout, and `128 KiB` body cap.

## Approaches Considered

1. **Selected — Integrate into `haldir-core` Sans-IO + `ArcSwap` (`CachedWebBait` / `CognitiveTarpit`) + `404`-fallback synthesis:** Zero per-request allocations on legitimate traffic, deterministic Zero-LLM output, reuses existing `CanaryEngine` revocation & `PassiveOnlySanitizer`, works in `standalone`, `inline`, and `forward_auth`.
2. **Rejected — Live HTML/JS response rewriting middleware:** Adds latency/memory per request and risks breaking real JS bundles or tripping DevTools (`sourceMappingURL`).
3. **Rejected — LLM-generated site camouflage:** Violates Haldir's Zero-LLM cost-asymmetry guarantee and adds startup/runtime failure modes.
