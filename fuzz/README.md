# Haldir Coverage-Guided Fuzzing Suite

Excluded workspace crate (`libfuzzer-sys`) covering all untrusted parser, canonicalizer, sanitizer, camouflage, exploit-trap, VFS shell, Tetragon JSONL, and zero-rule WAF boundaries (8 targets).

## Prerequisites

```bash
rustup toolchain install nightly
cargo install cargo-fuzz
```

## Targets

Run any target for 60 seconds from the repository root:

```bash
cargo +nightly fuzz run fuzz_canonical -- -max_total_time=60
cargo +nightly fuzz run fuzz_proxy_v2 -- -max_total_time=60
cargo +nightly fuzz run fuzz_sanitizer -- -max_total_time=60
cargo +nightly fuzz run fuzz_camouflage -- -max_total_time=60
cargo +nightly fuzz run fuzz_exploit_traps -- -max_total_time=60
cargo +nightly fuzz run fuzz_vfs_shell -- -max_total_time=60
cargo +nightly fuzz run fuzz_tetragon_json -- -max_total_time=60
cargo +nightly fuzz run fuzz_waf -- -max_total_time=60
```

| Target | Entrypoints & Invariants Verified |
| --- | --- |
| `fuzz_canonical` | `normalize_path`, `normalize_path_cow`, `contains_encoded_or_raw_null`; owned/cow parity & NUL rejection |
| `fuzz_proxy_v2` | `parse_proxy_v2_header`; header bounds (`16 <= consumed <= len`, `NeedMore(n > 0)`) |
| `fuzz_sanitizer` | `PassiveOnlySanitizer::sanitize`; arbitrary payload & origin handling, lossless `Ok` roundtrip |
| `fuzz_camouflage` | `CamouflageProfile::extract_from_samples` + `CognitiveTarpit::generate_http_node` (HTML & JSON) |
| `fuzz_exploit_traps` | `detect_exploit_with_source` + `render_exploit_decoy` on arbitrary URI/header pairs |
| `fuzz_vfs_shell` | `VirtualFs::with_ubuntu_seed` + `execute_builtin` (single & piped commands); `<= MAX_SHELL_OUTPUT_BYTES` & VFS quotas |
| `fuzz_tetragon_json` | `map_json_event` & `map_json_event_with_forensics` parity on arbitrary JSONL lines |
| `fuzz_waf` | `inspect_request`, `is_path_excluded`, and `AdaptiveRateGuard::check_and_record` (`tracked_ips() <= MAX_RATE_TRACKED_IPS`) |
