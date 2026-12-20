---
name: haldir-zero-mock-testing
description: Use when writing or reviewing tests in Haldir. Enforces the Zero-Mocks rule using real SQLite WAL, loopback servers, deterministic simulation, and property tests.
---

# Haldir Zero-Mock Testing Guide

Haldir forbids `mockall`, `mockito`, and `wiremock`. Every test exercises real code paths, real serialization, and real kernel/loopback I/O.

## Patterns by Layer

1. **Pure logic (`haldir-core`, `haldir-ebpf-common`)**:
   - Use deterministic unit tests and `proptest` property tests for canonicalization, canary verification, PROXY v2 parsing, classifier transitions, VFS quotas, and `PassiveOnlySanitizer`.
2. **Persistence (`haldir-storage`)**:
   - Open a real `SqliteStore` inside `tempfile::TempDir` to test WAL mode, schema migrations, idempotency keys, outbox backoff/retry, and retention pruning.
3. **HTTP, MCP, Webhooks, LLM (`haldir-http`, `haldir-llm`, `haldir-enforce`)**:
   - Bind real ephemeral `axum` / `tokio::net::TcpListener` servers on `127.0.0.1:0`.
   - Inject timeouts, 500s, malformed JSON, or slow streaming bodies from the real loopback peer to verify fail-open inline checks, circuit breakers, and HMAC + `ML-DSA-65` webhook verification.
4. **SSH (`haldir-ssh`)**:
   - Spawn the real `russh` listener on `127.0.0.1:0` and connect with a real `russh` client (see `crates/haldir-cli/tests/e2e_full_stack.rs`).
5. **Tetragon (`haldir-tetragon`)**:
   - Write real JSONL records into a `tempfile` path and spawn a real `tonic` gRPC server on loopback.
6. **Chaos, Restarts & Scale (`haldir-sim`)**:
   - Use deterministic seeded virtual time and fault injection (`run_simulation`, `run_multi_seed`, `run_honeyval_benchmark`). Never use `std::thread::sleep` for flaky timing assertions.

## Before Finishing

Run:
```bash
./scripts/check-agent-invariants.sh
cargo test --workspace
```
Confirm no mock crates entered any `Cargo.toml` and no test depends on external internet access.
