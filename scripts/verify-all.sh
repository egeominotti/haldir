#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

echo "==> [1/9] Agent invariants"
./scripts/check-agent-invariants.sh

echo "==> [2/9] Shell syntax check"
sh -n scripts/install.sh
bash -n scripts/check-agent-invariants.sh scripts/pull-behavior-kv.sh scripts/test-install.sh scripts/test-ops.sh scripts/verify-all.sh scripts/verify-tla.sh
echo "PASS: sh -n scripts/install.sh && bash -n bash scripts"

echo "==> [3/9] Installer Zero-Mock loopback tests and ops tooling tests"
./scripts/test-install.sh
./scripts/test-ops.sh

echo "==> [4/9] Clippy (all targets, -D warnings)"
cargo clippy --workspace --all-targets -- -D warnings

echo "==> [5/9] Workspace tests (unit, proptest, DST, Zero-Mock E2E)"
cargo test --workspace

echo "==> [6/9] TLA+ model checking (TLC)"
./scripts/verify-tla.sh

echo "==> [7/9] Kani formal proofs"
DEFAULT_KANI_IMAGE="ghcr.io/model-checking/kani:latest"
KANI_DOCKER_IMAGE="${HALDIR_KANI_DOCKER_IMAGE:-}"
if command -v cargo-kani >/dev/null 2>&1 || cargo kani --version >/dev/null 2>&1; then
    cargo kani -p haldir-core
    cargo kani -p haldir-ebpf-common
elif command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1 && {
    [[ -n "${KANI_DOCKER_IMAGE}" ]] || docker image inspect "${DEFAULT_KANI_IMAGE}" >/dev/null 2>&1
}; then
    image="${KANI_DOCKER_IMAGE:-${DEFAULT_KANI_IMAGE}}"
    echo "Using Kani Docker image: ${image}"
    docker run --rm -v "${REPO_ROOT}:/work" -w /work "${image}" \
        sh -eu -c 'cargo kani -p haldir-core && cargo kani -p haldir-ebpf-common'
else
    echo "SKIP: cargo-kani is not installed locally (verified in CI job 'formal-kani')."
    echo "      Install locally: cargo install --locked kani-verifier && cargo kani setup"
    echo "      Or run via Docker: HALDIR_KANI_DOCKER_IMAGE=<image> ./scripts/verify-all.sh"
fi

echo "==> [8/9] Deterministic Simulation Testing (200 seeds x 1000 ticks)"
cargo run --release --locked -p haldir-cli -- sim --seeds 200 --ticks 1000

echo "==> [9/9] Honeyval adversarial benchmark"
cargo run --release --locked -p haldir-cli -- eval

echo "All Haldir verification gates completed successfully."
