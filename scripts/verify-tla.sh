#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
TLA_DIR="${REPO_ROOT}/formal/tla"

# Keep downloaded tooling outside the repository so the working tree stays clean.
TLA_VERSION="${HALDIR_TLA_VERSION:-v1.8.0}"
TLA_EXPECTED_SHA256="${HALDIR_TLA_SHA256:-b6cd3c359d6b9f5ee8af6699fb8e0e87606cbbff644954fbe79fd8f4b68da6f7}"
TLA_URL="${HALDIR_TLA_URL:-https://github.com/tlaplus/tlaplus/releases/download/${TLA_VERSION}/tla2tools.jar}"
CACHE_DIR="${HALDIR_TLA_CACHE:-/tmp/haldir-tla-cache}"
CACHED_JAR="${CACHE_DIR}/tla2tools.jar"
DOCKER_IMAGE="${HALDIR_TLA_DOCKER_IMAGE:-eclipse-temurin:21-jre}"
TLC_WORKERS="${TLC_WORKERS:-auto}"

if [[ $# -gt 0 ]]; then
    SPECS=("$@")
else
    SPECS=("HaldirSafety" "HaldirRouter")
fi

# Note: In TLC, passing `-deadlock` *disables* deadlock checking.
# Set HALDIR_TLC_NO_DEADLOCK_CHECK=1 only if you explicitly want to disable it.
TLC_BASE_ARGS=(-workers "${TLC_WORKERS}" -cleanup)
if [[ "${HALDIR_TLC_NO_DEADLOCK_CHECK:-0}" == "1" ]]; then
    TLC_BASE_ARGS+=(-deadlock)
fi

verify_jar_checksum() {
    local jar_path="$1"
    if [[ "${TLA_VERSION}" != "v1.8.0" || -n "${HALDIR_TLA_URL:-}" ]] && [[ -z "${HALDIR_TLA_SHA256:-}" ]]; then
        return 0
    fi
    local actual=""
    if command -v sha256sum >/dev/null 2>&1; then
        actual="$(sha256sum "${jar_path}" | awk '{print $1}')"
    elif command -v shasum >/dev/null 2>&1; then
        actual="$(shasum -a 256 "${jar_path}" | awk '{print $1}')"
    else
        echo "error: neither sha256sum nor shasum found to verify ${jar_path}" >&2
        return 1
    fi
    if [[ "${actual}" != "${TLA_EXPECTED_SHA256}" ]]; then
        echo "error: SHA-256 mismatch for ${jar_path}" >&2
        echo "  expected: ${TLA_EXPECTED_SHA256}" >&2
        echo "  actual:   ${actual}" >&2
        return 1
    fi
}

ensure_tla_jar() {
    local jar_path="${TLA2TOOLS_JAR:-${CACHED_JAR}}"
    if [[ -f "${jar_path}" && -s "${jar_path}" ]]; then
        if [[ -z "${TLA2TOOLS_JAR:-}" ]]; then
            verify_jar_checksum "${jar_path}"
        fi
        printf '%s\n' "${jar_path}"
        return 0
    fi

    if [[ -n "${TLA2TOOLS_JAR:-}" ]]; then
        echo "error: TLA2TOOLS_JAR is set to '${TLA2TOOLS_JAR}', but file is missing or empty" >&2
        return 1
    fi

    mkdir -p "${CACHE_DIR}"
    local tmp_jar
    tmp_jar="$(mktemp "${CACHE_DIR}/tla2tools.jar.XXXXXX")"
    echo "Downloading tla2tools.jar (${TLA_VERSION}) to ${CACHED_JAR}..." >&2
    if ! curl -fsSL --retry 3 --max-time 120 -o "${tmp_jar}" "${TLA_URL}"; then
        rm -f "${tmp_jar}"
        echo "error: failed to download tla2tools.jar from ${TLA_URL}" >&2
        return 1
    fi
    if ! verify_jar_checksum "${tmp_jar}"; then
        rm -f "${tmp_jar}"
        return 1
    fi
    mv "${tmp_jar}" "${CACHED_JAR}"
    printf '%s\n' "${CACHED_JAR}"
}

normalize_spec_name() {
    local raw="$1"
    raw="${raw##*/}"
    raw="${raw%.tla}"
    printf '%s\n' "${raw}"
}

RUNNER=""
JAR_PATH=""
TMP_META=""

cleanup() {
    if [[ -n "${TMP_META}" && -d "${TMP_META}" ]]; then
        rm -rf "${TMP_META}"
    fi
}
trap cleanup EXIT

if command -v tlc >/dev/null 2>&1; then
    RUNNER="tlc"
elif command -v java >/dev/null 2>&1 && java -version >/dev/null 2>&1; then
    RUNNER="java"
    JAR_PATH="$(ensure_tla_jar)"
elif command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
    RUNNER="docker"
    JAR_PATH="$(ensure_tla_jar)"
else
    echo "error: no TLC runner available (install local 'tlc', OpenJDK + java, or start Docker)" >&2
    exit 1
fi

echo "Using TLA+ TLC runner: ${RUNNER}"

for raw_spec in "${SPECS[@]}"; do
    spec_name="$(normalize_spec_name "${raw_spec}")"
    tla_file="${TLA_DIR}/${spec_name}.tla"
    cfg_file="${TLA_DIR}/${spec_name}.cfg"

    if [[ ! -f "${tla_file}" ]]; then
        echo "error: missing TLA+ spec: ${tla_file}" >&2
        exit 1
    fi
    if [[ ! -f "${cfg_file}" ]]; then
        echo "error: missing TLA+ config: ${cfg_file}" >&2
        exit 1
    fi

    echo "==> Verifying ${spec_name}.tla (config: ${spec_name}.cfg)"
    case "${RUNNER}" in
        tlc)
            TMP_META="$(mktemp -d "${TMPDIR:-/tmp}/haldir-tlc-meta.XXXXXX")"
            (
                cd "${TLA_DIR}"
                tlc "${TLC_BASE_ARGS[@]}" -metadir "${TMP_META}" -config "${spec_name}.cfg" "${spec_name}.tla"
            )
            rm -rf "${TMP_META}"
            TMP_META=""
            ;;
        java)
            TMP_META="$(mktemp -d "${TMPDIR:-/tmp}/haldir-tlc-meta.XXXXXX")"
            (
                cd "${TLA_DIR}"
                java -XX:+UseParallelGC -cp "${JAR_PATH}" tlc2.TLC \
                    "${TLC_BASE_ARGS[@]}" -metadir "${TMP_META}" -config "${spec_name}.cfg" "${spec_name}.tla"
            )
            rm -rf "${TMP_META}"
            TMP_META=""
            ;;
        docker)
            jar_dir="$(cd "$(dirname "${JAR_PATH}")" && pwd)"
            jar_base="$(basename "${JAR_PATH}")"
            docker run --rm \
                -v "${TLA_DIR}:/specs:ro" \
                -v "${jar_dir}:/tla:ro" \
                -w /specs \
                "${DOCKER_IMAGE}" \
                java -XX:+UseParallelGC -cp "/tla/${jar_base}" tlc2.TLC \
                    "${TLC_BASE_ARGS[@]}" -metadir /tmp/tlc-meta -config "${spec_name}.cfg" "${spec_name}.tla"
            ;;
    esac
done

echo "All TLA+ specifications passed TLC verification."
