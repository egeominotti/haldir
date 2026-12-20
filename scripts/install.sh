#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
INSTALL_DIR="${HALDIR_INSTALL_DIR:-${HOME}/.local/bin}"
INSTALL_PATH="${INSTALL_DIR}/haldir"
RELEASE_REPO="${HALDIR_REPO:-egeominotti/haldir}"
MODE=""
RELEASE_TAG=""

usage() {
    cat <<'EOF'
Usage: install.sh [--from-source | --release <tag>]

Environment variables:
  HALDIR_INSTALL_DIR       Target directory for binary (default: ~/.local/bin)
  HALDIR_REPO              GitHub owner/repo for --release (default: egeominotti/haldir)
  HALDIR_RELEASE_BASE_URL  Override release download base URL
  CARGO_TARGET_DIR         Optional Cargo target directory for --from-source
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --from-source)
            MODE="source"
            shift
            ;;
        --release)
            if [[ $# -lt 2 || -z "$2" ]]; then
                echo "error: --release requires a tag argument" >&2
                exit 1
            fi
            MODE="release"
            RELEASE_TAG="$2"
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "error: unknown argument '$1'" >&2
            usage >&2
            exit 1
            ;;
    esac
done

detect_target() {
    local os arch
    os="$(uname -s)"
    arch="$(uname -m)"
    case "${os}:${arch}" in
        Darwin:arm64)          printf '%s\n' "aarch64-apple-darwin" ;;
        Darwin:x86_64)         printf '%s\n' "x86_64-apple-darwin" ;;
        Linux:x86_64)          printf '%s\n' "x86_64-unknown-linux-gnu" ;;
        Linux:aarch64|Linux:arm64) printf '%s\n' "aarch64-unknown-linux-gnu" ;;
        *)
            echo "error: unsupported platform ${os}/${arch} (supported: macOS arm64/x86_64, Linux x86_64/arm64)" >&2
            exit 1
            ;;
    esac
}

compute_sha256() {
    local file_path="$1"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "${file_path}" | awk '{print tolower($1)}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "${file_path}" | awk '{print tolower($1)}'
    else
        echo "error: neither sha256sum nor shasum found to verify archive integrity" >&2
        exit 1
    fi
}

TMP_DIR=""
TMP_BIN=""
cleanup() {
    if [[ -n "${TMP_DIR}" && -d "${TMP_DIR}" ]]; then
        rm -rf "${TMP_DIR}"
    fi
    if [[ -n "${TMP_BIN}" && -f "${TMP_BIN}" ]]; then
        rm -f "${TMP_BIN}"
    fi
}
trap cleanup EXIT

TARGET="$(detect_target)"

if [[ -z "${MODE}" ]]; then
    if [[ -f "${REPO_ROOT}/Cargo.toml" && -d "${REPO_ROOT}/crates/haldir-cli" ]]; then
        MODE="source"
    else
        echo "error: not inside the Haldir repository; pass --release <tag> or run from a checkout" >&2
        exit 1
    fi
fi

mkdir -p "${INSTALL_DIR}"

install_binary() {
    local src="$1"
    if [[ ! -f "${src}" ]]; then
        echo "error: built/extracted binary not found at ${src}" >&2
        exit 1
    fi
    TMP_BIN="$(mktemp "${INSTALL_DIR}/.haldir.tmp.XXXXXX")"
    cp "${src}" "${TMP_BIN}"
    chmod 0755 "${TMP_BIN}"
    mv "${TMP_BIN}" "${INSTALL_PATH}"
    TMP_BIN=""
}

case "${MODE}" in
    source)
        if ! command -v cargo >/dev/null 2>&1; then
            echo "error: cargo not found; install Rust 1.98+ or use --release <tag>" >&2
            exit 1
        fi
        echo "Building haldir from source (${TARGET})..."
        (
            cd "${REPO_ROOT}"
            cargo build --release --locked -p haldir-cli
        )
        target_dir="${CARGO_TARGET_DIR:-${REPO_ROOT}/target}"
        if [[ "${target_dir}" != /* ]]; then
            target_dir="${REPO_ROOT}/${target_dir}"
        fi
        install_binary "${target_dir}/release/haldir"
        ;;
    release)
        if [[ ! "${RELEASE_TAG}" =~ ^[A-Za-z0-9._-]+$ ]]; then
            echo "error: invalid release tag '${RELEASE_TAG}'" >&2
            exit 1
        fi
        for tool in curl tar awk; do
            if ! command -v "${tool}" >/dev/null 2>&1; then
                echo "error: required tool '${tool}' not found" >&2
                exit 1
            fi
        done
        base_url="${HALDIR_RELEASE_BASE_URL:-https://github.com/${RELEASE_REPO}/releases/download/${RELEASE_TAG}}"
        archive_name="haldir-${RELEASE_TAG}-${TARGET}.tar.gz"
        TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/haldir-install.XXXXXX")"
        archive_path="${TMP_DIR}/${archive_name}"
        checksum_path="${TMP_DIR}/${archive_name}.sha256"

        echo "Downloading ${base_url}/${archive_name}..."
        curl -fsSL --retry 3 --max-time 120 -o "${archive_path}" "${base_url}/${archive_name}"
        curl -fsSL --retry 3 --max-time 60 -o "${checksum_path}" "${base_url}/${archive_name}.sha256"

        expected="$(awk '{print tolower($1)}' "${checksum_path}" | head -n 1)"
        if [[ ! "${expected}" =~ ^[0-9a-f]{64}$ ]]; then
            echo "error: malformed SHA-256 checksum in ${archive_name}.sha256" >&2
            exit 1
        fi
        actual="$(compute_sha256 "${archive_path}")"
        if [[ "${actual}" != "${expected}" ]]; then
            echo "error: SHA-256 mismatch for ${archive_name}" >&2
            echo "  expected: ${expected}" >&2
            echo "  actual:   ${actual}" >&2
            exit 1
        fi

        # Consume full archive listings via awk (avoiding grep -q SIGPIPE under pipefail)
        # and reject absolute paths, parent traversal, symlinks, and hardlinks before extracting.
        tar_list="$(tar -tzf "${archive_path}")"
        if printf '%s\n' "${tar_list}" | awk '/^\// || /(^|\/)\.\.(\/|$)/ { found=1 } END { exit !found }'; then
            echo "error: refusing archive containing unsafe paths" >&2
            exit 1
        fi
        tar_verbose="$(tar -tvzf "${archive_path}")"
        if printf '%s\n' "${tar_verbose}" | awk '/^[lh]/ { found=1 } END { exit !found }'; then
            echo "error: refusing archive containing symlink or hardlink entries" >&2
            exit 1
        fi
        extract_dir="${TMP_DIR}/extract"
        mkdir -p "${extract_dir}"
        tar -xzf "${archive_path}" -C "${extract_dir}"
        bin_src="$(find "${extract_dir}" -type f -name haldir | head -n 1)"
        if [[ -z "${bin_src}" ]]; then
            echo "error: archive did not contain a 'haldir' binary" >&2
            exit 1
        fi
        install_binary "${bin_src}"
        ;;
esac

INSTALLED_VERSION="$("${INSTALL_PATH}" --version)"
echo "Installed ${INSTALLED_VERSION} -> ${INSTALL_PATH}"

case ":${PATH}:" in
    *":${INSTALL_DIR}:"*) ;;
    *)
        echo "Note: add ${INSTALL_DIR} to your PATH:"
        echo "  export PATH=\"${INSTALL_DIR}:\$PATH\""
        ;;
esac

echo ""
echo "Quickstart:"
echo "  1. haldir init"
echo "  2. haldir run --config haldir.toml"
