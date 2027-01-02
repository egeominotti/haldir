#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

OUT_DIR="${REPO_ROOT}/packages/haldir-edge/wasm"
WASM_TARGET="wasm32-unknown-unknown"
MANIFEST="${REPO_ROOT}/crates/haldir-wasm/Cargo.toml"

if ! rustup target list --installed | grep -qx "${WASM_TARGET}"; then
    echo "error: rustup target '${WASM_TARGET}' not installed (run: rustup target add ${WASM_TARGET})" >&2
    exit 1
fi

if ! command -v wasm-bindgen >/dev/null 2>&1; then
    echo "error: wasm-bindgen CLI not found (run: cargo install --locked wasm-bindgen-cli --version 0.2.100)" >&2
    exit 1
fi

echo "==> Building haldir-wasm (${WASM_TARGET}, release)"
cargo build --manifest-path "${MANIFEST}" --target "${WASM_TARGET}" --release

WASM_BIN="${REPO_ROOT}/crates/haldir-wasm/target/${WASM_TARGET}/release/haldir_wasm.wasm"
if [[ ! -f "${WASM_BIN}" ]]; then
    echo "error: compiled wasm artifact not found at ${WASM_BIN}" >&2
    exit 1
fi

mkdir -p "${OUT_DIR}"
wasm-bindgen \
    --target web \
    --out-dir "${OUT_DIR}" \
    --out-name haldir_wasm \
    "${WASM_BIN}"

# Remove unused generated package.json/.gitignore inside wasm/ so parent package.json owns packaging.
rm -f "${OUT_DIR}/package.json" "${OUT_DIR}/.gitignore"

SIZE_BYTES="$(wc -c < "${OUT_DIR}/haldir_wasm_bg.wasm" | tr -d ' ')"
echo "PASS: built ${OUT_DIR}/haldir_wasm_bg.wasm (${SIZE_BYTES} bytes)"
