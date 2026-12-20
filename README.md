```text
 ╔═══════════════════════════════════════════════════════════════════════════╗
 ║  ██╗  ██╗  █████╗  ██╗      ██████╗  ██╗ ██████╗    // ACTIVE DECEPTION   ║
 ║  ██║  ██║ ██╔══██╗ ██║      ██╔══██╗ ██║ ██╔══██╗   // ANTI-AI HONEYPOT   ║
 ║  ███████║ ███████║ ██║      ██║  ██║ ██║ ██████╔╝   // COGNITIVE TARPIT   ║
 ║  ██╔══██║ ██╔══██║ ██║      ██║  ██║ ██║ ██╔══██╗   // PQ-CRYPTO · eBPF   ║
 ║  ██║  ██║ ██║  ██║ ███████╗ ██████╔╝ ██║ ██║  ██║   // TETRAGON · PROXY   ║
 ║  ╚═╝  ╚═╝ ╚═╝  ╚═╝ ╚══════╝ ╚═════╝  ╚═╝ ╚═╝  ╚═╝   // TLA+ · KANI · DST  ║
 ╠═══════════════════════════════════════════════════════════════════════════╣
 ║  [>] GUARDIAN OF THE PERIMETER  ::  TRAP AI AGENTS  ::  DROP WIRE-SPEED   ║
 ╚═══════════════════════════════════════════════════════════════════════════╝
```

Haldir is a Rust active-deception perimeter and anti-AI honeypot built around a pure Sans-IO core (`haldir-core`).
It correlates cryptographic canaries, behavioral cadence signals, and Cilium Tetragon kernel telemetry into lock-free and wire-speed enforcement (XDP/eBPF, `nftables`/`pf`, and `ML-DSA-65` + HMAC signed webhooks).
Confirmed AI agents are steered into a deterministic, strictly passive cognitive tarpit guarded at compile time by `SafeDeceptionPayload` and `PassiveOnlySanitizer`, with optional OpenAI-compatible LLM escalation behind per-tier circuit breakers.
Core invariants are continuously verified with TLA+ model checking, Kani proofs, SQLite WAL outbox tests, and zero-`unsafe` userspace crates.
