#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

echo "==> [1/8] Agent invariants"
./scripts/check-agent-invariants.sh

echo "==> [2/8] Shell syntax check"
bash -n scripts/*.sh
echo "PASS: bash -n scripts/*.sh"

echo "==> [3/8] Clippy (all targets, -D warnings)"
cargo clippy --workspace --all-targets -- -D warnings

echo "==> [4/8] Workspace tests (unit, proptest, DST, Zero-Mock E2E)"
cargo test --workspace

echo "==> [5/8] TLA+ model checking (TLC)"
./scripts/verify-tla.sh

echo "==> [6/8] Kani formal proofs"
if command -v cargo-kani >/dev/null 2>&1 || cargo kani --version >/dev/null 2>&1; then
    cargo kani -p haldir-core
    cargo kani -p haldir-ebpf-common
else
    echo "SKIP: cargo-kani is not installed locally (verified in CI job 'formal-kani')."
    echo "      Install with: cargo install --locked kani-verifier && cargo kani setup"
fi

echo "==> [7/8] Deterministic Simulation Testing (200 seeds x 1000 ticks)"
cargo run --release -p haldir-cli -- sim --seeds 200 --ticks 1000

echo "==> [8/8] Honeyval adversarial benchmark"
cargo run --release -p haldir-cli -- eval

echo "All Haldir verification gates completed successfully."
