#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
TLA_DIR="${REPO_ROOT}/formal/tla"

# Keep downloaded tooling outside the repository so the working tree stays clean.
TLA_VERSION="${HALDIR_TLA_VERSION:-v1.8.0}"
TLA_PINNED_V1_8_0_SHA256="b6cd3c359d6b9f5ee8af6699fb8e0e87606cbbff644954fbe79fd8f4b68da6f7"
if [[ -n "${HALDIR_TLA_SHA256:-}" ]]; then
    TLA_EXPECTED_SHA256="${HALDIR_TLA_SHA256}"
elif [[ "${TLA_VERSION}" == "v1.8.0" && -z "${HALDIR_TLA_URL:-}" ]]; then
    TLA_EXPECTED_SHA256="${TLA_PINNED_V1_8_0_SHA256}"
else
    TLA_EXPECTED_SHA256=""
fi
TLA_URL="${HALDIR_TLA_URL:-https://github.com/tlaplus/tlaplus/releases/download/${TLA_VERSION}/tla2tools.jar}"
if [[ -n "${XDG_CACHE_HOME:-}" ]]; then
    DEFAULT_CACHE_DIR="${XDG_CACHE_HOME}/haldir/tla"
elif [[ -n "${HOME:-}" ]]; then
    DEFAULT_CACHE_DIR="${HOME}/.cache/haldir/tla"
else
    DEFAULT_CACHE_DIR="${TMPDIR:-/tmp}/haldir-tla-cache-$(id -u)"
fi
CACHE_DIR="${HALDIR_TLA_CACHE:-${DEFAULT_CACHE_DIR}}"
SAFE_TLA_VERSION="${TLA_VERSION//[^A-Za-z0-9._-]/_}"
CACHED_JAR="${CACHE_DIR}/tla2tools-${SAFE_TLA_VERSION}.jar"
DOCKER_IMAGE="${HALDIR_TLA_DOCKER_IMAGE:-eclipse-temurin:21-jre}"
TLC_WORKERS="${TLC_WORKERS:-auto}"

if [[ $# -gt 0 ]]; then
    SPECS=("$@")
else
    SPECS=("HaldirSafety" "HaldirRouter" "HaldirSafetyTrace")
fi

# Note: In TLC, passing `-deadlock` *disables* deadlock checking.
# Set HALDIR_TLC_NO_DEADLOCK_CHECK=1 only if you explicitly want to disable it.
TLC_BASE_ARGS=(-workers "${TLC_WORKERS}" -cleanup)
if [[ "${HALDIR_TLC_NO_DEADLOCK_CHECK:-0}" == "1" ]]; then
    TLC_BASE_ARGS+=(-deadlock)
fi

verify_jar_checksum() {
    local jar_path="$1"
    if [[ -z "${TLA_EXPECTED_SHA256}" ]]; then
        if [[ "${HALDIR_TLA_ALLOW_UNVERIFIED:-0}" == "1" ]]; then
            echo "warning: skipping SHA-256 verification for ${jar_path} (HALDIR_TLA_ALLOW_UNVERIFIED=1)" >&2
            return 0
        fi
        echo "error: refusing unverified tla2tools.jar (${TLA_VERSION} from ${TLA_URL})" >&2
        echo "  set HALDIR_TLA_SHA256=<sha256> to verify, or HALDIR_TLA_ALLOW_UNVERIFIED=1 to override" >&2
        return 1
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
        JAR_PATH="${jar_path}"
        return 0
    fi

    if [[ -n "${TLA2TOOLS_JAR:-}" ]]; then
        echo "error: TLA2TOOLS_JAR is set to '${TLA2TOOLS_JAR}', but file is missing or empty" >&2
        return 1
    fi

    if [[ -z "${TLA_EXPECTED_SHA256}" && "${HALDIR_TLA_ALLOW_UNVERIFIED:-0}" != "1" ]]; then
        echo "error: refusing unverified download of tla2tools.jar (${TLA_VERSION} from ${TLA_URL})" >&2
        echo "  set HALDIR_TLA_SHA256=<sha256> to verify, or HALDIR_TLA_ALLOW_UNVERIFIED=1 to override" >&2
        return 1
    fi

    mkdir -p "${CACHE_DIR}"
    TMP_JAR="$(mktemp "${CACHE_DIR}/tla2tools-${SAFE_TLA_VERSION}.jar.XXXXXX")"
    echo "Downloading tla2tools.jar (${TLA_VERSION}) to ${CACHED_JAR}..." >&2
    if ! curl -fsSL --retry 3 --max-time 120 -o "${TMP_JAR}" "${TLA_URL}"; then
        rm -f "${TMP_JAR}"
        TMP_JAR=""
        echo "error: failed to download tla2tools.jar from ${TLA_URL}" >&2
        return 1
    fi
    if ! verify_jar_checksum "${TMP_JAR}"; then
        rm -f "${TMP_JAR}"
        TMP_JAR=""
        return 1
    fi
    mv "${TMP_JAR}" "${CACHED_JAR}"
    TMP_JAR=""
    JAR_PATH="${CACHED_JAR}"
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
TMP_JAR=""
TRACE_DIR=""

cleanup() {
    if [[ -n "${TMP_META}" && -d "${TMP_META}" ]]; then
        rm -rf "${TMP_META}"
    fi
    if [[ -n "${TRACE_DIR}" && -d "${TRACE_DIR}" ]]; then
        rm -rf "${TRACE_DIR}"
    fi
    if [[ -n "${TMP_JAR}" && -f "${TMP_JAR}" ]]; then
        rm -f "${TMP_JAR}"
    fi
}
trap cleanup EXIT

if command -v tlc >/dev/null 2>&1; then
    RUNNER="tlc"
elif command -v java >/dev/null 2>&1 && java -version >/dev/null 2>&1; then
    RUNNER="java"
    ensure_tla_jar
elif command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
    RUNNER="docker"
    ensure_tla_jar
else
    echo "error: no TLC runner available (install local 'tlc', OpenJDK + java, or start Docker)" >&2
    exit 1
fi

echo "Using TLA+ TLC runner: ${RUNNER}"

run_tlc() {
    local work_dir="$1"
    local spec_name="$2"
    case "${RUNNER}" in
        tlc)
            TMP_META="$(mktemp -d "${TMPDIR:-/tmp}/haldir-tlc-meta.XXXXXX")"
            (
                cd "${work_dir}"
                tlc "${TLC_BASE_ARGS[@]}" -metadir "${TMP_META}" -config "${spec_name}.cfg" "${spec_name}.tla"
            )
            rm -rf "${TMP_META}"
            TMP_META=""
            ;;
        java)
            TMP_META="$(mktemp -d "${TMPDIR:-/tmp}/haldir-tlc-meta.XXXXXX")"
            local -a java_opts=(-XX:+UseParallelGC)
            if [[ -n "${HALDIR_TLC_JAVA_OPTS:-}" ]]; then
                read -r -a java_opts <<< "${HALDIR_TLC_JAVA_OPTS}"
            fi
            (
                cd "${work_dir}"
                java "${java_opts[@]}" -cp "${JAR_PATH}" tlc2.TLC \
                    "${TLC_BASE_ARGS[@]}" -metadir "${TMP_META}" -config "${spec_name}.cfg" "${spec_name}.tla"
            )
            rm -rf "${TMP_META}"
            TMP_META=""
            ;;
        docker)
            local jar_abs
            local jar_base
            jar_abs="$(cd "$(dirname "${JAR_PATH}")" && pwd)/$(basename "${JAR_PATH}")"
            jar_base="$(basename "${jar_abs}")"
            docker run --rm \
                -v "${work_dir}:/specs:ro" \
                -v "${jar_abs}:/tla/${jar_base}:ro" \
                -w /specs \
                "${DOCKER_IMAGE}" \
                java -XX:+UseParallelGC -cp "/tla/${jar_base}" tlc2.TLC \
                    "${TLC_BASE_ARGS[@]}" -metadir /tmp/tlc-meta -config "${spec_name}.cfg" "${spec_name}.tla"
            ;;
    esac
}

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

    if [[ "${spec_name}" == "HaldirSafetyTrace" ]]; then
        TRACE_DIR="$(mktemp -d "${TMPDIR:-/tmp}/haldir-tla-trace.XXXXXX")"
        echo "==> Exporting Rust execution trace for ${spec_name}.tla"
        (
            cd "${REPO_ROOT}"
            cargo run --quiet -p haldir-sim --example export_tla_trace -- "${TRACE_DIR}/HaldirRustTrace.tla"
        )
        cp "${TLA_DIR}/HaldirSafety.tla" "${TLA_DIR}/HaldirSafetyTrace.tla" "${TLA_DIR}/HaldirSafetyTrace.cfg" "${TRACE_DIR}/"
        echo "==> Verifying ${spec_name}.tla (config: ${spec_name}.cfg)"
        run_tlc "${TRACE_DIR}" "${spec_name}"
        rm -rf "${TRACE_DIR}"
        TRACE_DIR=""
    else
        echo "==> Verifying ${spec_name}.tla (config: ${spec_name}.cfg)"
        run_tlc "${TLA_DIR}" "${spec_name}"
    fi
done

echo "All TLA+ specifications passed TLC verification."
