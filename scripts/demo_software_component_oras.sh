#!/usr/bin/env bash
# ==============================================================================
# Trusted OSS Registry — Interactive Software Component & ORAS Demo (Bash)
# ==============================================================================
# Software-component counterpart to scripts/demo_container_acquisition_oras.sh
# and Bash edition of scripts/demo_software_component_oras.ps1.
#
# Demonstrates FAQ #10 end-to-end across 8 paginated Operations Team pages:
#   Stage 0   : [Platform Ops / SRE] Registry health & OCI v2 conformance
#   Stage 1   : [Developers] Component catalog, clean versions & HTTP 451 state
#   Stage 2A  : [Developers + ORAS] Query component SBOM/CBOM (ORAS + /bom/lookup)
#   Stage 2B  : [Governance / AppSec] CBOM crypto risk, cert hygiene & PQC posture
#   Stage 3   : [Orchestrators / Pipeline Owners] Hybrid GPG + ML-DSA-65 gate
#   Stage 4   : [Governance / GRC] Quarantined versions, reasons & provenance
#   Stage 5   : [Cross-Team Handoff] Safe upgrade recommendations & 6-Gate summary
# ==============================================================================
set -euo pipefail

# ------------------------------------------------------------------------------
# Defaults & CLI Arguments
# ------------------------------------------------------------------------------
COMPONENT_ARG=""
ECOSYSTEM="auto"
TARGET_VERSION=""
OCI_IMAGE=""
NAMESPACE=""
REGISTRY_HOST="oss.jsigroup.local:8080"
SCHEME="http"
PROOF_DIR=""
KEEP_PROOF_DIR=false
DETAILED=false
RAW_JSON=false
SHOW_HEADERS=false
NO_PAUSE=false
NO_CLEAR=false
OPEN_DASHBOARD=false
TRANSCRIPT_PATH=""

# ANSI Colors
C_RESET=$'\033[0m'
C_DARK_CYAN=$'\033[36m'
C_CYAN=$'\033[96m'
C_DARK_GRAY=$'\033[90m'
C_GRAY=$'\033[37m'
C_WHITE=$'\033[97m'
C_YELLOW=$'\033[93m'
C_DARK_YELLOW=$'\033[33m'
C_GREEN=$'\033[92m'
C_DARK_GREEN=$'\033[32m'
C_RED=$'\033[91m'
C_BLUE=$'\033[94m'
C_MAGENTA=$'\033[95m'

show_usage() {
  echo ""
  echo "${C_DARK_CYAN}================================================================================${C_RESET}"
  echo "${C_CYAN}  Trusted OSS Registry — Software Component & ORAS Verification Demo (Bash)${C_RESET}"
  echo "${C_DARK_CYAN}================================================================================${C_RESET}"
  echo "${C_YELLOW}Demonstrates FAQ #10: query software components with ORAS & Gatekeeper APIs,${C_RESET}"
  echo "${C_YELLOW}inspect quarantined versions with reasons, and suggest safe local version bumps.${C_RESET}"
  echo ""
  echo "${C_WHITE}Usage:${C_RESET}"
  echo "${C_GRAY}  ./scripts/demo_software_component_oras.sh <component> [Options]${C_RESET}"
  echo ""
  echo "${C_WHITE}Component Formats:${C_RESET}"
  echo "${C_GRAY}  requests                                   (defaults to pypi)${C_RESET}"
  echo "${C_GRAY}  pypi:requests@2.32.3                       (explicit ecosystem & version)${C_RESET}"
  echo "${C_GRAY}  pkg:pypi/requests@2.32.3                   (canonical Package URL)${C_RESET}"
  echo "${C_GRAY}  maven:org.springframework.boot:spring-boot-starter-web${C_RESET}"
  echo "${C_GRAY}  pkg:maven/org.springframework.boot/spring-boot-starter-web@3.4.0${C_RESET}"
  echo ""
  echo "${C_WHITE}Options:${C_RESET}"
  echo "${C_GRAY}  --component <spec>          Target software component (or positional arg 1)${C_RESET}"
  echo "${C_GRAY}  --ecosystem <eco>           auto | pypi | maven | oci (default: auto)${C_RESET}"
  echo "${C_GRAY}  --version <ver>             Specific version to inspect (optional)${C_RESET}"
  echo "${C_GRAY}  --oci-image <repo:tag>      Optional OCI/ORAS bundle to inspect via oras CLI${C_RESET}"
  echo "${C_GRAY}  --namespace <ns>            Explicit OCI cache namespace (with --oci-image)${C_RESET}"
  echo "${C_GRAY}  --registry-host <host:port> Registry host (default: oss.jsigroup.local:8080)${C_RESET}"
  echo "${C_GRAY}  --scheme <http|https>       URL scheme (default: http)${C_RESET}"
  echo "${C_GRAY}  --proof-dir <dir>           Directory for downloaded BOMs & signatures${C_RESET}"
  echo "${C_GRAY}  --keep-proof-dir            Preserve temporary proof directory on exit${C_RESET}"
  echo "${C_GRAY}  --detailed                  Expanded key/value summaries & full package lists${C_RESET}"
  echo "${C_GRAY}  --raw-json                  Print full raw JSON payloads${C_RESET}"
  echo "${C_GRAY}  --show-headers              Print all HTTP response headers & ORAS --debug${C_RESET}"
  echo "${C_GRAY}  --no-clear                  Keep interactive pauses without clearing screen${C_RESET}"
  echo "${C_GRAY}  --no-pause                  Run continuously without pauses (CI/transcripts)${C_RESET}"
  echo "${C_GRAY}  --open-dashboard            Launch the Security Advisory Center UI in default browser${C_RESET}"
  echo "${C_GRAY}  --transcript <path>         Save ANSI-colored output transcript to file${C_RESET}"
  echo "${C_GRAY}  -h, --help                  Show this usage guide${C_RESET}"
  echo ""
  echo "${C_WHITE}Examples:${C_RESET}"
  echo "${C_DARK_GRAY}  # Inspect PyPI 'requests' for quarantined versions, reasons & safe upgrades${C_RESET}"
  echo "${C_GREEN}  ./scripts/demo_software_component_oras.sh \"pypi:requests\"${C_RESET}"
  echo ""
  echo "${C_DARK_GRAY}  # Inspect PyPI component AND query an OCI bundle's embedded packages via ORAS${C_RESET}"
  echo "${C_GREEN}  ./scripts/demo_software_component_oras.sh \"pypi:requests\" --oci-image \"chainguard/jre:latest\" --no-clear${C_RESET}"
  echo ""
  echo "${C_DARK_GRAY}  # Inspect a Maven artifact using canonical PURL in non-interactive detailed mode${C_RESET}"
  echo "${C_GREEN}  ./scripts/demo_software_component_oras.sh \"pkg:maven/org.springframework.boot/spring-boot-starter-web\" --detailed --no-pause --transcript ./demo-software.log${C_RESET}"
  echo ""
}

if [[ $# -eq 0 ]]; then
  show_usage
  exit 0
fi

POSITIONAL_SET=false
while [[ $# -gt 0 ]]; do
  case "$1" in
    -h|--help)
      show_usage
      exit 0
      ;;
    --component|--package|--purl)
      COMPONENT_ARG="${2:-}"
      shift 2
      ;;
    --ecosystem)
      ECOSYSTEM="${2:-auto}"
      shift 2
      ;;
    --version)
      TARGET_VERSION="${2:-}"
      shift 2
      ;;
    --oci-image|--image)
      OCI_IMAGE="${2:-}"
      shift 2
      ;;
    --namespace)
      NAMESPACE="${2:-}"
      shift 2
      ;;
    --registry-host)
      REGISTRY_HOST="${2:-}"
      shift 2
      ;;
    --scheme)
      SCHEME="${2:-}"
      shift 2
      ;;
    --proof-dir)
      PROOF_DIR="${2:-}"
      shift 2
      ;;
    --keep-proof-dir)
      KEEP_PROOF_DIR=true
      shift
      ;;
    --detailed|--full-output|--show-all)
      DETAILED=true
      shift
      ;;
    --raw-json)
      RAW_JSON=true
      shift
      ;;
    --show-headers)
      SHOW_HEADERS=true
      shift
      ;;
    --no-pause|--non-interactive|--batch)
      NO_PAUSE=true
      shift
      ;;
    --no-clear)
      NO_CLEAR=true
      shift
      ;;
    --open-dashboard|--open-ui)
      OPEN_DASHBOARD=true
      shift
      ;;
    --transcript|--transcript-path)
      TRANSCRIPT_PATH="${2:-}"
      shift 2
      ;;
    -*)
      echo "${C_RED}[ERROR] Unknown option: $1${C_RESET}" >&2
      show_usage >&2
      exit 2
      ;;
    *)
      if [[ "${POSITIONAL_SET}" == "false" ]]; then
        COMPONENT_ARG="$1"
        POSITIONAL_SET=true
        shift
      else
        echo "${C_RED}[ERROR] Unexpected positional argument: $1${C_RESET}" >&2
        exit 2
      fi
      ;;
  esac
done

if [[ "${SCHEME}" != "http" && "${SCHEME}" != "https" ]]; then
  echo "${C_RED}[ERROR] --scheme must be 'http' or 'https'.${C_RESET}" >&2
  exit 2
fi

ECOSYSTEM="$(printf '%s' "${ECOSYSTEM}" | tr '[:upper:]' '[:lower:]')"
case "${ECOSYSTEM}" in
  auto|pypi|maven|oci) ;;
  *)
    echo "${C_RED}[ERROR] --ecosystem must be one of: auto, pypi, maven, oci.${C_RESET}" >&2
    exit 2
    ;;
esac

for req_bin in curl jq sha256sum; do
  if ! command -v "${req_bin}" >/dev/null 2>&1; then
    echo "${C_RED}[ERROR] Required tool '${req_bin}' not found on PATH.${C_RESET}" >&2
    exit 1
  fi
done

# ------------------------------------------------------------------------------
# Parse Component Spec (PURL, <eco>:<name>[@ver], or bare name)
# ------------------------------------------------------------------------------
RAW_SPEC="$(printf '%s' "${COMPONENT_ARG}" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
if [[ -z "${RAW_SPEC}" ]]; then
  echo "${C_RED}[ERROR] Target component cannot be empty.${C_RESET}" >&2
  exit 2
fi

COMPONENT_NAME="${RAW_SPEC}"
PARSED_ECO=""
PARSED_VER=""

if [[ "${RAW_SPEC}" =~ ^pkg:([a-zA-Z0-9._-]+)/(.+)$ ]]; then
  PARSED_ECO="$(printf '%s' "${BASH_REMATCH[1]}" | tr '[:upper:]' '[:lower:]')"
  REST="${BASH_REMATCH[2]}"
  if [[ "${REST}" == *@* ]]; then
    COMPONENT_NAME="${REST%@*}"
    PARSED_VER="${REST##*@}"
  else
    COMPONENT_NAME="${REST}"
  fi
  if [[ "${PARSED_ECO}" == "maven" && "${COMPONENT_NAME}" == */* ]]; then
    COMPONENT_NAME="${COMPONENT_NAME/\//:}"
  fi
elif [[ "${RAW_SPEC}" =~ ^(pypi|maven|oci):(.+)$ ]]; then
  PARSED_ECO="$(printf '%s' "${BASH_REMATCH[1]}" | tr '[:upper:]' '[:lower:]')"
  REST="${BASH_REMATCH[2]}"
  if [[ "${REST}" == *@* ]]; then
    COMPONENT_NAME="${REST%@*}"
    PARSED_VER="${REST##*@}"
  else
    COMPONENT_NAME="${REST}"
  fi
else
  if [[ "${RAW_SPEC}" == *@* ]]; then
    COMPONENT_NAME="${RAW_SPEC%@*}"
    PARSED_VER="${RAW_SPEC##*@}"
  fi
  if [[ "${COMPONENT_NAME}" == *:* && "${ECOSYSTEM}" == "auto" ]]; then
    # Could be Maven group:artifact
    PARSED_ECO="maven"
  fi
fi

if [[ "${ECOSYSTEM}" == "auto" ]]; then
  ECOSYSTEM="${PARSED_ECO:-pypi}"
fi
if [[ -z "${TARGET_VERSION}" && -n "${PARSED_VER}" ]]; then
  TARGET_VERSION="${PARSED_VER}"
fi

# If ecosystem is oci and --oci-image was not separately provided, use component
if [[ "${ECOSYSTEM}" == "oci" && -z "${OCI_IMAGE}" ]]; then
  if [[ -n "${TARGET_VERSION}" ]]; then
    OCI_IMAGE="${COMPONENT_NAME}:${TARGET_VERSION}"
  else
    OCI_IMAGE="${COMPONENT_NAME}:latest"
  fi
fi

# ------------------------------------------------------------------------------
# Transcript & Output Helpers
# ------------------------------------------------------------------------------
if [[ -n "${TRANSCRIPT_PATH}" ]]; then
  mkdir -p "$(dirname "${TRANSCRIPT_PATH}")"
  {
    printf '%s**********************%s\n' "${C_DARK_GRAY}" "${C_RESET}"
    printf '%sANSI Color Transcript Start: %s%s\n' "${C_DARK_GRAY}" "$(date '+%Y-%m-%d %H:%M:%S %z')" "${C_RESET}"
    printf '%sHost: %s | User: %s | Shell: bash %s%s\n' "${C_DARK_GRAY}" "$(hostname)" "${USER:-unknown}" "${BASH_VERSION}" "${C_RESET}"
    printf '%s**********************%s\n' "${C_DARK_GRAY}" "${C_RESET}"
  } > "${TRANSCRIPT_PATH}"
fi

out_line() {
  local color="$1"
  shift
  local msg="$*"
  printf '%s%s%s\n' "${color}" "${msg}" "${C_RESET}"
  if [[ -n "${TRANSCRIPT_PATH}" ]]; then
    printf '%s%s%s\n' "${color}" "${msg}" "${C_RESET}" >> "${TRANSCRIPT_PATH}"
  fi
}

write_banner() {
  local title="$1"
  local line="================================================================================"
  out_line "" ""
  out_line "${C_DARK_CYAN}" "${line}"
  out_line "${C_CYAN}" "  ${title}"
  out_line "${C_DARK_CYAN}" "${line}"
}

write_box_wrapped() {
  local color="$1"
  local first_prefix="$2"
  local cont_prefix="$3"
  local text="$4"
  local width=76
  local avail=$(( width - ${#first_prefix} ))
  local line=""
  local is_first=true
  local word cand p full pad

  for word in ${text}; do
    if [[ -z "${line}" ]]; then
      cand="${word}"
    else
      cand="${line} ${word}"
    fi
    if (( ${#cand} > avail )) && [[ -n "${line}" ]]; then
      if [[ "${is_first}" == "true" ]]; then p="${first_prefix}"; else p="${cont_prefix}"; fi
      full="${p}${line}"
      pad=$(( width - ${#full} ))
      (( pad < 0 )) && pad=0
      out_line "${color}" "$(printf '║ %s%*s ║' "${full}" "${pad}" "")"
      line="${word}"
      is_first=false
    else
      line="${cand}"
    fi
  done
  if [[ -n "${line}" ]]; then
    if [[ "${is_first}" == "true" ]]; then p="${first_prefix}"; else p="${cont_prefix}"; fi
    full="${p}${line}"
    pad=$(( width - ${#full} ))
    (( pad < 0 )) && pad=0
    out_line "${color}" "$(printf '║ %s%*s ║' "${full}" "${pad}" "")"
  fi
}

write_team_banner() {
  local border_color="$1"
  local team="$2"
  local role_mission="$3"
  local backstory="$4"
  local security_focus="$5"
  local oras_actions="$6"
  shift 6
  local top="╔══════════════════════════════════════════════════════════════════════════════╗"
  local mid="╟──────────────────────────────────────────────────────────────────────────────╢"
  local bot="╚══════════════════════════════════════════════════════════════════════════════╝"

  out_line "" ""
  out_line "${border_color}" "${top}"
  write_box_wrapped "${C_WHITE}"       "TEAM USE CASE : " "                " "${team}"
  if [[ -n "${oras_actions}" ]]; then
    write_box_wrapped "${C_YELLOW}"    "ORAS WORKFLOW : " "                " "${oras_actions}"
  fi
  out_line "${border_color}" "${mid}"
  write_box_wrapped "${C_CYAN}"        "ROLE & MISSION: " "                " "${role_mission}"
  write_box_wrapped "${C_WHITE}"       "THE BACKSTORY : " "                " "${backstory}"
  write_box_wrapped "${C_DARK_YELLOW}" "SECURITY FOCUS: " "                " "${security_focus}"
  out_line "${border_color}" "${mid}"
  local h
  for h in "$@"; do
    write_box_wrapped "${C_GRAY}" "  • " "    " "${h}"
  done
  out_line "${border_color}" "${bot}"
}

write_section() {
  out_line "" ""
  out_line "${C_YELLOW}" ">>> $1"
}

write_kv() {
  local key="$1"
  local val="${2:-}"
  local color="${3:-${C_GRAY}}"
  local formatted
  formatted="$(printf '    %-22s : %s' "${key}" "${val}")"
  out_line "${color}" "${formatted}"
}

TOTAL_DEMO_PAGES=8

wait_demo_page() {
  local page_num="$1"
  local next_title="$2"
  if [[ "${NO_PAUSE}" == "true" ]] || [[ ! -t 0 ]]; then
    return 0
  fi

  printf '\n'
  printf '%s--------------------------------------------------------------------------------%s\n' "${C_DARK_GRAY}" "${C_RESET}"
  printf '%s  [Page %d/%d] Up Next: %s%s\n' "${C_YELLOW}" "${page_num}" "${TOTAL_DEMO_PAGES}" "${next_title}" "${C_RESET}"
  printf '%s  Press [Enter] to continue, [c] continuous mode, or [q] to quit: %s' "${C_DARK_CYAN}" "${C_RESET}"
  local reply=""
  read -r reply || true
  local choice
  choice="$(printf '%s' "${reply}" | tr '[:upper:]' '[:lower:]' | xargs)"
  if [[ "${choice}" == "q" || "${choice}" == "quit" ]]; then
    printf '%s  Demo ended by presenter.%s\n' "${C_DARK_YELLOW}" "${C_RESET}"
    exit 0
  elif [[ "${choice}" == "c" || "${choice}" == "continue" ]]; then
    NO_PAUSE=true
    printf '%s  Continuing without further pauses...%s\n' "${C_DARK_YELLOW}" "${C_RESET}"
    return 0
  fi
  if [[ "${NO_CLEAR}" != "true" ]]; then
    clear 2>/dev/null || true
  fi
}

print_json_preview() {
  local label="$1"
  local file_path="$2"
  local max_lines="${3:-24}"
  if [[ ! -s "${file_path}" ]]; then
    out_line "${C_DARK_CYAN}" "  [${label}]"
    out_line "${C_GRAY}" "             <empty body>"
    return 0
  fi
  local formatted
  if jq . "${file_path}" >/dev/null 2>&1; then
    formatted="$(jq . "${file_path}")"
  else
    formatted="$(cat "${file_path}")"
  fi
  out_line "${C_DARK_CYAN}" "  [${label}]"
  local total_lines
  total_lines="$(printf '%s\n' "${formatted}" | wc -l | tr -d ' ')"
  if [[ "${DETAILED}" != "true" && "${max_lines}" -gt 0 && "${total_lines}" -gt "${max_lines}" ]]; then
    printf '%s\n' "${formatted}" | head -n "${max_lines}" | while IFS= read -r line; do
      out_line "${C_GRAY}" "             ${line}"
    done
    out_line "${C_GRAY}" "             ... ($((total_lines - max_lines)) more lines truncated; pass --detailed to show full body)"
  else
    printf '%s\n' "${formatted}" | while IFS= read -r line; do
      out_line "${C_GRAY}" "             ${line}"
    done
  fi
}

urlencode() {
  jq -rn --arg s "$1" '$s | @uri'
}

HTTP_STATUS=0
HTTP_BODY_FILE=""
HTTP_HDR_FILE=""
HTTP_REQ_SEQ=0

logged_http_request() {
  local uri="$1"
  local show_body="${2:-false}"
  local max_lines="${3:-20}"
  local out_file="${4:-}"

  HTTP_REQ_SEQ=$((HTTP_REQ_SEQ + 1))
  HTTP_HDR_FILE="${PROOF_DIR}/.http_${HTTP_REQ_SEQ}.hdr"
  if [[ -n "${out_file}" ]]; then
    HTTP_BODY_FILE="${out_file}"
  else
    HTTP_BODY_FILE="${PROOF_DIR}/.http_${HTTP_REQ_SEQ}.body"
  fi

  out_line "${C_BLUE}" "  [REQUEST ] GET ${uri}"

  local tmp_body="${PROOF_DIR}/.http_${HTTP_REQ_SEQ}.tmp"
  HTTP_STATUS="$(curl -sS -m 120 -D "${HTTP_HDR_FILE}" -o "${tmp_body}" -w '%{http_code}' "${uri}" || echo "000")"
  if [[ "${HTTP_STATUS}" == "000" ]]; then
    out_line "${C_RED}" "  [ERROR   ] Connection failed to ${uri}"
    exit 1
  fi

  if [[ -n "${out_file}" && "${HTTP_STATUS}" == "200" ]]; then
    mv -f "${tmp_body}" "${out_file}"
  else
    mv -f "${tmp_body}" "${HTTP_BODY_FILE}"
  fi

  local status_color="${C_RED}"
  if (( HTTP_STATUS >= 200 && HTTP_STATUS < 300 )); then
    status_color="${C_GREEN}"
  elif (( HTTP_STATUS == 451 )); then
    status_color="${C_MAGENTA}"
  elif (( HTTP_STATUS == 404 )); then
    status_color="${C_YELLOW}"
  fi

  local cache_hdr clen_hdr ctype_hdr
  cache_hdr="$(grep -i '^x-cache-status:' "${HTTP_HDR_FILE}" | tail -n1 | cut -d':' -f2- | tr -d '\r' | xargs || true)"
  clen_hdr="$(grep -i '^content-length:' "${HTTP_HDR_FILE}" | tail -n1 | cut -d':' -f2- | tr -d '\r' | xargs || true)"
  ctype_hdr="$(grep -i '^content-type:' "${HTTP_HDR_FILE}" | tail -n1 | cut -d':' -f2- | tr -d '\r' | xargs || true)"

  local meta_parts=()
  [[ -n "${cache_hdr}" ]] && meta_parts+=("cache: ${cache_hdr}")
  [[ -n "${clen_hdr}" ]] && meta_parts+=("${clen_hdr} bytes")
  [[ -n "${ctype_hdr}" ]] && meta_parts+=("${ctype_hdr}")
  local meta_suffix=""
  if (( ${#meta_parts[@]} > 0 )); then
    local joined
    joined="$(IFS='|'; printf '%s' "${meta_parts[*]}" | sed 's/|/ | /g')"
    meta_suffix=" (${joined})"
  fi

  out_line "${status_color}" "  [RESPONSE] HTTP ${HTTP_STATUS}${meta_suffix}"

  if [[ -n "${out_file}" && "${HTTP_STATUS}" == "200" && -f "${out_file}" ]]; then
    local fsize fsha
    fsize="$(wc -c < "${out_file}" | tr -d ' ')"
    fsha="$(sha256sum "${out_file}" | awk '{print $1}')"
    out_line "${C_DARK_GREEN}" "  [DOWNLOAD] $(basename "${out_file}") (${fsize} bytes | sha256:${fsha:0:12}...) -> ${out_file}"
  fi

  if [[ "${SHOW_HEADERS}" == "true" ]]; then
    grep ':' "${HTTP_HDR_FILE}" | tr -d '\r' | sort -f | while IFS= read -r hline; do
      out_line "${C_DARK_GRAY}" "             ${hline}"
    done
  fi

  if [[ "${show_body}" == "true" ]]; then
    print_json_preview "BODY    " "${HTTP_BODY_FILE}" "${max_lines}"
  fi
}

CLI_EXIT=0
CLI_OUT=""

logged_cli() {
  local allow_nonzero="$1"
  local quiet_out="$2"
  shift 2

  local display_cmd=""
  local arg
  for arg in "$@"; do
    if [[ "${arg}" =~ [[:space:]] ]]; then
      display_cmd="${display_cmd} \"${arg}\""
    else
      display_cmd="${display_cmd} ${arg}"
    fi
  done
  out_line "${C_BLUE}" "  [CLI CMD ]${display_cmd}"

  set +e
  CLI_OUT="$("$@" 2>&1)"
  CLI_EXIT=$?
  set -e

  if [[ "${quiet_out}" != "true" && -n "${CLI_OUT}" ]]; then
    out_line "${C_DARK_CYAN}" "  [CLI OUT ]"
    printf '%s\n' "${CLI_OUT}" | while IFS= read -r line; do
      out_line "${C_GRAY}" "             ${line}"
    done
  fi

  if [[ "${CLI_EXIT}" -ne 0 && "${allow_nonzero}" != "true" ]]; then
    out_line "${C_RED}" "  [FAIL] Command exited with code ${CLI_EXIT}:${display_cmd}"
    exit "${CLI_EXIT}"
  fi
}

# ------------------------------------------------------------------------------
# Initialization & Proof Directory
# ------------------------------------------------------------------------------
REGISTRY_URL="${SCHEME}://${REGISTRY_HOST}"
ORAS_COMMON_ARGS=()
[[ "${SCHEME}" == "http" ]] && ORAS_COMMON_ARGS+=(--plain-http)
ORAS_VERBOSE_ARGS=("${ORAS_COMMON_ARGS[@]}")
[[ "${SHOW_HEADERS}" == "true" ]] && ORAS_VERBOSE_ARGS+=(--debug)

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
PQC_VERIFY_SCRIPT="${REPO_ROOT}/client-templates/pqc-verify.py"

CREATED_TEMP_DIR=false
if [[ -z "${PROOF_DIR}" ]]; then
  PROOF_DIR="$(mktemp -d "${TMPDIR:-/tmp}/trusted-oss-sw-demo.XXXXXX")"
  CREATED_TEMP_DIR=true
else
  mkdir -p "${PROOF_DIR}"
fi

cleanup() {
  if [[ "${CREATED_TEMP_DIR}" == "true" && "${KEEP_PROOF_DIR}" != "true" && -d "${PROOF_DIR}" ]]; then
    rm -rf "${PROOF_DIR}" || true
  fi
  if [[ -n "${TRANSCRIPT_PATH}" && -f "${TRANSCRIPT_PATH}" ]]; then
    {
      printf '%s**********************%s\n' "${C_DARK_GRAY}" "${C_RESET}"
      printf '%sANSI Color Transcript End: %s%s\n' "${C_DARK_GRAY}" "$(date '+%Y-%m-%d %H:%M:%S %z')" "${C_RESET}"
      printf '%s**********************%s\n' "${C_DARK_GRAY}" "${C_RESET}"
    } >> "${TRANSCRIPT_PATH}"
  fi
}
trap cleanup EXIT

GATE_CATALOG="PENDING"
GATE_SBOM="PENDING"
GATE_CBOM="PENDING"
GATE_SIGNATURES="PENDING"
GATE_QUARANTINE="PENDING"
GATE_UPGRADE="PENDING"

SAFE_VERSION=""
RESOLVED_PURL=""
ARTIFACT_SHA256=""
SBOM_FILE="${PROOF_DIR}/sbom.cdx.json"
CBOM_FILE="${PROOF_DIR}/cbom.cdx.json"
SBOM_SIG_GPG="${PROOF_DIR}/sbom.cdx.json.asc"
SBOM_SIG_PQC="${PROOF_DIR}/sbom.cdx.json.mldsa65"
CBOM_SIG_GPG="${PROOF_DIR}/cbom.cdx.json.asc"
CBOM_SIG_PQC="${PROOF_DIR}/cbom.cdx.json.mldsa65"

# ------------------------------------------------------------------------------
# Intro Page & Operations Team Roadmap
# ------------------------------------------------------------------------------
if [[ "${NO_PAUSE}" != "true" && "${NO_CLEAR}" != "true" && -t 0 ]]; then
  clear 2>/dev/null || true
fi

write_banner "TRUSTED OSS REGISTRY — SOFTWARE COMPONENT & ORAS VERIFICATION DEMO (FAQ #10)"
out_line "${C_WHITE}" "  Registry URL  : ${REGISTRY_URL}"
out_line "${C_WHITE}" "  Ecosystem     : ${ECOSYSTEM}"
out_line "${C_WHITE}" "  Component     : ${COMPONENT_NAME}${TARGET_VERSION:+@${TARGET_VERSION}}"
if [[ -n "${OCI_IMAGE}" ]]; then
  out_line "${C_WHITE}" "  ORAS Bundle   : ${OCI_IMAGE}"
fi

if [[ "${RAW_JSON}" == "true" ]]; then
  MODE_TEXT="RAW JSON (parsed summaries + full raw JSON bodies)"
elif [[ "${DETAILED}" == "true" ]]; then
  MODE_TEXT="DETAILED (expanded key/value summaries, full SBOM & quarantine lists)"
else
  MODE_TEXT="COMPACT KEY/VALUE (pass --detailed for expanded lists, --raw-json for raw JSON)"
fi
[[ "${SHOW_HEADERS}" == "true" ]] && MODE_TEXT="${MODE_TEXT} + raw headers & ORAS --debug"
out_line "${C_WHITE}" "  Output Mode   : ${MODE_TEXT}"

if [[ "${NO_PAUSE}" == "true" ]]; then
  PAGING_TEXT="CONTINUOUS (--no-pause)"
elif [[ "${NO_CLEAR}" == "true" ]]; then
  PAGING_TEXT="PAGINATED (interactive pause per team section, no screen clear)"
else
  PAGING_TEXT="PAGINATED (interactive pause & screen clear per team section)"
fi
out_line "${C_WHITE}" "  Presentation  : ${PAGING_TEXT}"
out_line "${C_WHITE}" "  Proof Dir     : ${PROOF_DIR}"

HAS_ORAS=false
if command -v oras >/dev/null 2>&1; then
  HAS_ORAS=true
  ORAS_VER="$(oras version 2>&1 | grep -m1 'Version:' | xargs || echo "installed")"
  out_line "${C_WHITE}" "  ORAS CLI      : ${ORAS_VER}"
else
  out_line "${C_YELLOW}" "  ORAS CLI      : not found (optional unless --oci-image is set; install via 'brew install oras')"
fi

out_line "" ""
out_line "${C_YELLOW}" "  DEMO ROADMAP BY OPERATIONS TEAM (FAQ #10 WALKTHROUGH):"
out_line "${C_GRAY}" "    1. Platform Ops / SRE             -> Stage 0  : Registry health & OCI v2 conformance"
out_line "${C_GRAY}" "    2. Developers                     -> Stage 1  : Component catalog, clean versions & HTTP 451 state"
out_line "${C_GRAY}" "    3. Developers (ORAS + /bom/lookup)-> Stage 2A : Query software component & pull SBOM/CBOM"
out_line "${C_GRAY}" "    4. Governance / AppSec            -> Stage 2B : CBOM crypto risk, cert hygiene & PQC posture"
out_line "${C_GRAY}" "    5. Orchestrators / Pipeline Owners-> Stage 3  : Hybrid GPG + ML-DSA-65 signature gate"
out_line "${C_GRAY}" "    6. Governance / GRC               -> Stage 4  : Quarantined versions, block reasons & provenance"
out_line "${C_GRAY}" "    7. Cross-Team Handoff             -> Stage 5  : Safe local package bumps & 6-Gate approval"

wait_demo_page 0 "Stage 0 — Platform Ops / SRE (Registry Health & OCI v2)"

# ------------------------------------------------------------------------------
# STAGE 0: Health & OCI v2 Conformance Check (Platform Ops / SRE)
# ------------------------------------------------------------------------------
write_team_banner "${C_DARK_CYAN}" \
  "PLATFORM OPS / SRE" \
  "Operates shared CNCF Harbor & Gatekeeper artifact registries, signing infrastructure, and quarantine scanners for Python, Java, and OCI workloads." \
  "Built on the open-source CNCF Harbor OCI/ORAS registry, Gatekeeper adds unified PyPI/Maven/OCI quarantine and signing. Before teams query packages, SRE verifies liveness, CVSS threshold, signing readiness, and Harbor OCI v2 conformance." \
  "Confirming fail-closed scanning and dual signing are live before any developer or CI runner trusts the catalog." \
  "" \
  "Verify Gatekeeper liveness, CVSS policy threshold & signing readiness" \
  "Confirm OCI v2 / ORAS conformance alongside PyPI & Maven endpoints"
write_banner "STAGE 0 — REGISTRY HEALTH & OCI V2 CONFORMANCE CHECK"

write_section "0.1 Gatekeeper Liveness & Signing Authority Readiness"
logged_http_request "${REGISTRY_URL}/healthz" "${RAW_JSON}" 12
if [[ "${HTTP_STATUS}" == "200" && -s "${HTTP_BODY_FILE}" ]]; then
  write_kv "Status"         "$(jq -r '.status // "unknown"' "${HTTP_BODY_FILE}")" "${C_GREEN}"
  write_kv "Version"        "$(jq -r '.version // "unknown"' "${HTTP_BODY_FILE}")" "${C_CYAN}"
  write_kv "Role / Bus"     "$(jq -r '(.role // "unknown") + " / " + (.bus_backend // "unknown")' "${HTTP_BODY_FILE}")"
  write_kv "Signing Ready"  "$(jq -r '.signing_authority_ready // "false"' "${HTTP_BODY_FILE}")" "${C_GREEN}"
  write_kv "CVSS Threshold" "$(jq -r '.cvss_fail_threshold // "7.0"' "${HTTP_BODY_FILE}")"
fi

write_section "0.2 OCI Distribution Spec v2 Root Probe"
logged_http_request "${REGISTRY_URL}/v2/" "${RAW_JSON}" 10
if [[ "${HTTP_STATUS}" == "200" && -s "${HTTP_BODY_FILE}" ]]; then
  write_kv "Proxy Cache" "$(jq -r '.harbor_proxy_cache // "n/a"' "${HTTP_BODY_FILE}")"
  write_kv "Status"      "$(jq -r '.status // "unknown"' "${HTTP_BODY_FILE}")" "${C_GREEN}"
fi

wait_demo_page 1 "Stage 1 — Developers (Component Catalog & HTTP 451 Quarantine State)"

# ------------------------------------------------------------------------------
# STAGE 1: Component Catalog, Clean Versions & Quarantine State (Developers)
# ------------------------------------------------------------------------------
write_team_banner "${C_GREEN}" \
  "DEVELOPERS" \
  "Manages local pyproject.toml, requirements.txt, pom.xml, and build.gradle dependencies without hitting surprise HTTP 451 build breaks." \
  "A developer's build hit HTTP 451 or needs a vetted package version. Instead of retrying blindly, they query Gatekeeper's catalog to see every cached clean version, every quarantined version, and the active serving_latest_version." \
  "Preventing vulnerable or malicious PyPI/Maven packages from entering local dev environments or CI builds." \
  "" \
  "Inspect cached CLEAN vs. QUARANTINED versions for the target component" \
  "Identify the active serving_latest_version tagged by Gatekeeper" \
  "Eliminate blind HTTP 451 retry loops in pip, uv, and Maven"
write_banner "STAGE 1 — COMPONENT CATALOG, CLEAN VERSIONS & QUARANTINE STATE"

ENC_COMP="$(urlencode "${COMPONENT_NAME}")"
VULN_FILE="${PROOF_DIR}/catalog-vulnerabilities.json"
write_section "1.1 Query Unified Component Lifecycle (/catalog/vulnerabilities)"
logged_http_request "${REGISTRY_URL}/catalog/vulnerabilities?ecosystem=${ECOSYSTEM}&components=${ENC_COMP}&verify_signatures=true" "${RAW_JSON}" 25 "${VULN_FILE}"

CLEAN_COUNT=0
QUAR_COUNT=0
TOTAL_COUNT=0
if [[ "${HTTP_STATUS}" == "200" && -s "${VULN_FILE}" ]]; then
  TOTAL_COUNT="$(jq -r '.summary.total // 0' "${VULN_FILE}")"
  CLEAN_COUNT="$(jq -r '.summary.clean // 0' "${VULN_FILE}")"
  QUAR_COUNT="$(jq -r '.summary.quarantined // 0' "${VULN_FILE}")"
  CVSS_THRESH="$(jq -r '.cvss_fail_threshold // "7.0"' "${VULN_FILE}")"
  SAFE_VERSION="$(jq -r '.history[0].serving_latest_version // empty' "${VULN_FILE}")"
  if [[ -z "${SAFE_VERSION}" ]]; then
    SAFE_VERSION="$(jq -r '[.components[] | select(.vulnerability_status == "CLEAN") | .version][0] // empty' "${VULN_FILE}")"
  fi
  if [[ -z "${TARGET_VERSION}" ]]; then
    TARGET_VERSION="${SAFE_VERSION}"
  fi
  if [[ -z "${TARGET_VERSION}" ]]; then
    TARGET_VERSION="$(jq -r '.components[0].version // empty' "${VULN_FILE}")"
  fi

  write_kv "CVSS Fail Threshold" "${CVSS_THRESH}"
  write_kv "Catalog Summary"     "total=${TOTAL_COUNT} | clean=${CLEAN_COUNT} | quarantined=${QUAR_COUNT}" "${C_CYAN}"
  write_kv "Serving Latest"      "${SAFE_VERSION:-none cached yet}" "$([[ -n "${SAFE_VERSION}" ]] && echo "${C_GREEN}" || echo "${C_YELLOW}")"

  if (( CLEAN_COUNT > 0 )); then
    out_line "${C_GREEN}" "  [RELEASABLE CLEAN VERSIONS]"
    LIM=5
    [[ "${DETAILED}" == "true" ]] && LIM=9999
    while IFS=$'\t' read -r c_ver c_clam c_cvss c_gpg c_pqc c_tags; do
      [[ -z "${c_ver}" ]] && continue
      write_kv "Clean [${c_ver}]" "ClamAV=${c_clam} | maxCVSS=${c_cvss} | GPG=${c_gpg} | PQC=${c_pqc} | tags=${c_tags}" "${C_GREEN}"
    done < <(jq -r --argjson lim "${LIM}" '[.components[] | select(.vulnerability_status == "CLEAN")][0:$lim][] | [(.version // ""), (.clamav_status // ""), ((.max_cvss // 0)|tostring), ((.signature_valid // false)|tostring), ((.pqc_signed // false)|tostring), ((.tags // []) | join(","))] | @tsv' "${VULN_FILE}")
  fi

  if (( QUAR_COUNT > 0 )); then
    out_line "${C_RED}" "  [QUARANTINED / BLOCKED VERSIONS (HTTP 451)]"
    while IFS=$'\t' read -r q_ver q_cvss q_cves q_rep; do
      [[ -z "${q_ver}" ]] && continue
      write_kv "Blocked [${q_ver}]" "maxCVSS=${q_cvss} | CVEs=${q_cves} | safe_replacement=${q_rep:-none}" "${C_RED}"
    done < <(jq -r '(.quarantined // [])[] | [(.version // ""), ((.max_cvss // 0)|tostring), ((.cve_ids // []) | join(", ")), (.superseded_by // "")] | @tsv' "${VULN_FILE}")
  fi

  if (( CLEAN_COUNT > 0 )); then
    GATE_CATALOG="PASS (${CLEAN_COUNT} clean, ${QUAR_COUNT} quarantined)"
  elif (( QUAR_COUNT > 0 )); then
    GATE_CATALOG="WARN (0 clean cached, ${QUAR_COUNT} quarantined — run --remediate)"
  else
    GATE_CATALOG="WARN (not cached yet in ${ECOSYSTEM})"
  fi
else
  GATE_CATALOG="FAIL (HTTP ${HTTP_STATUS})"
fi

wait_demo_page 2 "Stage 2A — Developers + ORAS (FAQ #10 Step 1: Query Component & BOMs)"

# ------------------------------------------------------------------------------
# STAGE 2A: FAQ #10 Step 1 — Query Component via ORAS & /bom/lookup
# ------------------------------------------------------------------------------
write_team_banner "${C_GREEN}" \
  "DEVELOPERS (USING ORAS + /bom/lookup — FAQ #10 STEP 1)" \
  "Inspects software packages, transitive dependencies, and attached CycloneDX 1.6 SBOM/CBOM attestations before locking versions." \
  "For OCI/ORAS bundles, the developer runs 'oras resolve', 'oras discover', and 'oras blob fetch' to inspect embedded software packages. For native PyPI/Maven packages, they query '/bom/lookup?purl=...' to pull the same dual-signed CycloneDX 1.6 SBOM and CBOM." \
  "Verifying exact software bill of materials and SHA-256 integrity across both OCI bundles and native language ecosystems." \
  "oras resolve  |  oras discover  |  oras blob fetch  |  /bom/lookup" \
  "Inspect OCI/ORAS bundles and list embedded packages from SBOM referrers" \
  "Fetch signed CycloneDX 1.6 SBOM & CBOM for native PyPI/Maven via PURL" \
  "Save BOMs and detached signatures locally for offline verification"
write_banner "STAGE 2A — QUERY SOFTWARE COMPONENT & PULL SBOM/CBOM (FAQ #10 STEP 1)"

if [[ -n "${OCI_IMAGE}" ]]; then
  write_section "2.1 ORAS Query for OCI/ORAS Software Bundle (${OCI_IMAGE})"
  if [[ "${HAS_ORAS}" == "true" ]]; then
    OCI_REPO="${OCI_IMAGE%:*}"
    OCI_TAG="${OCI_IMAGE##*:}"
    [[ "${OCI_REPO}" == "${OCI_IMAGE}" ]] && OCI_TAG="latest"
    OCI_NS="${NAMESPACE}"
    if [[ -z "${OCI_NS}" ]]; then
      FIRST_SEG="$(printf '%s' "${OCI_REPO%%/*}" | tr '[:upper:]' '[:lower:]')"
      case "${FIRST_SEG}" in
        ghcr.io) OCI_NS="ghcr-cache"; OCI_REPO="${OCI_REPO#*/}" ;;
        cgr.dev) OCI_NS="chainguard-cache"; OCI_REPO="${OCI_REPO#*/}" ;;
        docker.io|registry-1.docker.io|index.docker.io) OCI_NS="docker-cache"; OCI_REPO="${OCI_REPO#*/}" ;;
        quay.io) OCI_NS="quay-cache"; OCI_REPO="${OCI_REPO#*/}" ;;
        *-cache) OCI_NS="${FIRST_SEG}" ;;
        *) OCI_NS="${FIRST_SEG}-cache" ;;
      esac
    fi
    if [[ "${OCI_NS}" == "chainguard-cache" ]]; then
      ORAS_REF="${REGISTRY_HOST}/chainguard-cache/${OCI_REPO}:${OCI_TAG}"
    else
      ORAS_REF="${REGISTRY_HOST}/virtual/${OCI_NS}/${OCI_REPO}:${OCI_TAG}"
    fi

    logged_cli "true" "false" oras resolve "${ORAS_VERBOSE_ARGS[@]}" "${ORAS_REF}"
    OCI_DIGEST="$(printf '%s\n' "${CLI_OUT}" | grep -E '^sha256:' | tail -n1 | tr -d '\r' | xargs || true)"
    if [[ -n "${OCI_DIGEST}" ]]; then
      ORAS_DISC_REF="${REGISTRY_HOST}/${OCI_NS}/${OCI_REPO}@${OCI_DIGEST}"
      [[ "${OCI_NS}" != "chainguard-cache" ]] && ORAS_DISC_REF="${REGISTRY_HOST}/virtual/${OCI_NS}/${OCI_REPO}@${OCI_DIGEST}"
      logged_cli "true" "false" oras discover "${ORAS_VERBOSE_ARGS[@]}" --artifact-type "application/vnd.cyclonedx+json" --format tree "${ORAS_DISC_REF}"
      logged_cli "true" "true" oras discover "${ORAS_COMMON_ARGS[@]}" --artifact-type "application/vnd.cyclonedx+json" --format json "${ORAS_DISC_REF}"
      OCI_SBOM_DIGEST="$(printf '%s' "${CLI_OUT}" | jq -r '[.referrers[]? | select(.annotations["io.cyclonedx.type"]=="sbom")][0].digest // empty' 2>/dev/null || true)"
      if [[ -n "${OCI_SBOM_DIGEST}" ]]; then
        OCI_SBOM_OUT="${PROOF_DIR}/oci-bundle-sbom.cdx.json"
        logged_cli "true" "false" oras blob fetch "${ORAS_VERBOSE_ARGS[@]}" --output "${OCI_SBOM_OUT}" "${REGISTRY_HOST}/${OCI_NS}/${OCI_REPO}@${OCI_SBOM_DIGEST}"
        if [[ -s "${OCI_SBOM_OUT}" ]]; then
          OCI_COMP_CNT="$(jq -r '(.components // []) | length' "${OCI_SBOM_OUT}")"
          write_kv "ORAS Embedded Pkgs" "${OCI_COMP_CNT} components in ${OCI_IMAGE}" "${C_GREEN}"
          if (( OCI_COMP_CNT > 0 )); then
            OCI_PREV="$(jq -r '[.components[0:8][] | (.name + "@" + (.version // ""))] | join(", ")' "${OCI_SBOM_OUT}")"
            write_kv "Sample Packages" "${OCI_PREV}" "${C_CYAN}"
          fi
        fi
      fi
    else
      out_line "${C_YELLOW}" "  [WARN] Could not resolve ${ORAS_REF} via ORAS (ensure image is cached or pull-through succeeded)."
    fi
  else
    out_line "${C_YELLOW}" "  [WARN] 'oras' CLI not installed; skipping live ORAS bundle inspection."
  fi
fi

# Build canonical PURL for /bom/lookup
if [[ -n "${TARGET_VERSION}" ]]; then
  if [[ "${ECOSYSTEM}" == "maven" && "${COMPONENT_NAME}" == *:* ]]; then
    RESOLVED_PURL="pkg:maven/${COMPONENT_NAME/://}@${TARGET_VERSION}"
  else
    RESOLVED_PURL="pkg:${ECOSYSTEM}/${COMPONENT_NAME}@${TARGET_VERSION}"
  fi
fi

write_section "2.2 Fetch Signed CycloneDX 1.6 SBOM & CBOM via /bom/lookup"
SBOM_LOOKUP_FILE="${PROOF_DIR}/bom-lookup-sbom.json"
CBOM_LOOKUP_FILE="${PROOF_DIR}/bom-lookup-cbom.json"

if [[ -n "${RESOLVED_PURL}" ]]; then
  ENC_PURL="$(urlencode "${RESOLVED_PURL}")"
  write_kv "Canonical PURL" "${RESOLVED_PURL}" "${C_CYAN}"

  logged_http_request "${REGISTRY_URL}/bom/lookup?purl=${ENC_PURL}&bom_type=sbom&include_signatures=true" "${RAW_JSON}" 20 "${SBOM_LOOKUP_FILE}"
  if [[ "${HTTP_STATUS}" == "200" && -s "${SBOM_LOOKUP_FILE}" ]]; then
    ARTIFACT_SHA256="$(jq -r '.artifact_sha256 // ""' "${SBOM_LOOKUP_FILE}")"
    jq -r '.sbom // empty' "${SBOM_LOOKUP_FILE}" > "${SBOM_FILE}"
    jq -r '.signature_gpg // empty' "${SBOM_LOOKUP_FILE}" > "${SBOM_SIG_GPG}"
    jq -r '.signature_mldsa65 // empty' "${SBOM_LOOKUP_FILE}" > "${SBOM_SIG_PQC}"
    SBOM_COMP_CNT="$(jq -r '(.components // []) | length' "${SBOM_FILE}" 2>/dev/null || echo 0)"
    write_kv "Artifact SHA-256" "${ARTIFACT_SHA256:-n/a}"
    write_kv "SBOM Components"  "${SBOM_COMP_CNT}" "${C_GREEN}"
    write_kv "Detached Sigs"    "GPG=$([[ -s "${SBOM_SIG_GPG}" ]] && echo "present" || echo "missing") | ML-DSA-65=$([[ -s "${SBOM_SIG_PQC}" ]] && echo "present" || echo "missing")" "${C_CYAN}"
    GATE_SBOM="PASS (CycloneDX 1.6, ${SBOM_COMP_CNT} components)"
  else
    out_line "${C_YELLOW}" "  [WARN] /bom/lookup (sbom) returned HTTP ${HTTP_STATUS} for ${RESOLVED_PURL}."
    GATE_SBOM="WARN (HTTP ${HTTP_STATUS} for ${RESOLVED_PURL})"
  fi

  logged_http_request "${REGISTRY_URL}/bom/lookup?purl=${ENC_PURL}&bom_type=cbom&include_signatures=true" "${RAW_JSON}" 20 "${CBOM_LOOKUP_FILE}"
  if [[ "${HTTP_STATUS}" == "200" && -s "${CBOM_LOOKUP_FILE}" ]]; then
    jq -r '.cbom // empty' "${CBOM_LOOKUP_FILE}" > "${CBOM_FILE}"
    jq -r '.signature_gpg // empty' "${CBOM_LOOKUP_FILE}" > "${CBOM_SIG_GPG}"
    jq -r '.signature_mldsa65 // empty' "${CBOM_LOOKUP_FILE}" > "${CBOM_SIG_PQC}"
  else
    out_line "${C_YELLOW}" "  [WARN] /bom/lookup (cbom) returned HTTP ${HTTP_STATUS} for ${RESOLVED_PURL}."
  fi
else
  out_line "${C_YELLOW}" "  [WARN] No cached version found to construct a PURL for /bom/lookup (pass --version <ver> or prime the component)."
  GATE_SBOM="WARN (no cached version)"
fi

wait_demo_page 3 "Stage 2B — Governance / AppSec (CBOM Crypto Risk & PQC Posture)"

# ------------------------------------------------------------------------------
# STAGE 2B: Governance & AppSec — CBOM Crypto Risk & PQC Posture
# ------------------------------------------------------------------------------
write_team_banner "${C_MAGENTA}" \
  "GOVERNANCE, RISK & COMPLIANCE / APPSEC" \
  "Evaluates cryptographic algorithms, certificate hygiene, and Post-Quantum Cryptography (CNSA 2.0 / FIPS 203-204) readiness across software packages." \
  "Before approving a Python wheel, Java JAR, or container bundle for production, AppSec inspects the signed CBOM and /catalog/crypto-risk to separate Active vs. Passive crypto risks." \
  "Detecting weak ciphers (MD5/SHA-1/RC4), expired truststore certs, and PQC compiled-vs-coding gaps early." \
  "Inspecting CycloneDX 1.6 CBOM & /catalog/crypto-risk" \
  "Separate Active vs. Passive cryptographic risks in software archives" \
  "Audit embedded X.509/JKS certificates for expiration and weak keys" \
  "Track Post-Quantum (ML-KEM / ML-DSA) adoption across libraries"
write_banner "STAGE 2B — GOVERNANCE WORKFLOW: CBOM CRYPTO RISK & PQC POSTURE"

if [[ -s "${CBOM_FILE}" ]]; then
  cbom_prop() {
    jq -r --arg k "$1" --arg d "$2" '[.metadata.properties[]? | select(.name == $k) | .value][0] // $d' "${CBOM_FILE}"
  }
  CBOM_STATUS="$(cbom_prop "trusted-oss:crypto-scan-status" "UNKNOWN")"
  CBOM_SCOPE="$(cbom_prop "trusted-oss:scan-scope" "archive")"
  RISK_LEVEL="$(cbom_prop "trusted-oss:crypto-risk-level" "NONE")"
  ACTIVE_CNT="$(cbom_prop "trusted-oss:active-risk-count" "0")"
  PASSIVE_CNT="$(cbom_prop "trusted-oss:passive-risk-count" "0")"
  PQC_ADOPT="$(cbom_prop "trusted-oss:pqc-adoption-status" "UNKNOWN")"
  CERT_EXP="$(cbom_prop "trusted-oss:cert-expired" "0")"
  CERT_WEAK="$(cbom_prop "trusted-oss:cert-weak-keys" "0")"

  write_kv "Scan Status / Scope" "${CBOM_STATUS} [${CBOM_SCOPE}]" "${C_CYAN}"
  write_kv "Risk Level"          "${RISK_LEVEL} (Active=${ACTIVE_CNT}, Passive=${PASSIVE_CNT})"
  write_kv "Certs Expired/Weak"  "expired=${CERT_EXP} | weak_keys=${CERT_WEAK}"
  write_kv "PQC Adoption"        "${PQC_ADOPT}" "${C_CYAN}"

  if (( CERT_EXP > 0 || CERT_WEAK > 0 )); then
    GATE_CBOM="FAIL (${CBOM_STATUS} | expired=${CERT_EXP} weak=${CERT_WEAK})"
  elif (( ACTIVE_CNT > 0 )); then
    GATE_CBOM="WARN (${CBOM_STATUS} | risk=${RISK_LEVEL} active=${ACTIVE_CNT})"
  else
    GATE_CBOM="PASS (${CBOM_STATUS} | risk=${RISK_LEVEL} | ${PQC_ADOPT})"
  fi
else
  GATE_CBOM="WARN (CBOM not downloaded)"
fi

write_section "2.3 Catalog Cryptographic Risk Posture (/catalog/crypto-risk)"
logged_http_request "${REGISTRY_URL}/catalog/crypto-risk?ecosystem=${ECOSYSTEM}&components=${ENC_COMP}" "${RAW_JSON}" 25
if [[ "${HTTP_STATUS}" == "200" && -s "${HTTP_BODY_FILE}" ]]; then
  write_kv "Matched Records" "$(jq -r '.count // 0' "${HTTP_BODY_FILE}")" "${C_CYAN}"
fi

wait_demo_page 4 "Stage 3 — Orchestrators & Pipeline Owners (Hybrid Signatures)"

# ------------------------------------------------------------------------------
# STAGE 3: Public Keys & Detached Signatures (Orchestrators / Pipeline Owners)
# ------------------------------------------------------------------------------
write_team_banner "${C_YELLOW}" \
  "ORCHESTRATORS & PIPELINE OWNERS (ADMISSION GATE)" \
  "Enforces signed-only artifact admission in CI/CD pipelines before builds install packages or promote releases." \
  "The pipeline downloads Gatekeeper's classical RSA-3072 GPG and Post-Quantum NIST FIPS 204 ML-DSA-65 public keys and verifies the detached signatures on the fetched SBOM and CBOM offline." \
  "Guaranteeing zero tampering in transit and quantum-resilient supply-chain integrity." \
  "Verifying Detached GPG (.asc) & ML-DSA-65 (.mldsa65) Signatures" \
  "Fetch Registry public keys from /keys/" \
  "Verify RSA-3072 GPG detached signatures offline with gpg --verify" \
  "Verify NIST FIPS 204 ML-DSA-65 post-quantum signatures with pqc-verify.py"
write_banner "STAGE 3 — PUBLIC KEYS & DETACHED CRYPTOGRAPHIC SIGNATURES"

write_section "3.1 Fetch Registry Public Signing Keys (GPG & ML-DSA-65)"
GPG_PUB_FILE="${PROOF_DIR}/trusted-oss-pubkey.asc"
PQC_PUB_FILE="${PROOF_DIR}/trusted-oss-mldsa65.pub"
logged_http_request "${REGISTRY_URL}/keys/trusted-oss-pubkey.asc" "false" 5 "${GPG_PUB_FILE}"
logged_http_request "${REGISTRY_URL}/keys/trusted-oss-mldsa65.pub" "false" 5 "${PQC_PUB_FILE}"
logged_http_request "${REGISTRY_URL}/keys/trusted-oss-mldsa65.fingerprint" "true" 5

SIG_VERIFIED_PARTS=()
if command -v gpg >/dev/null 2>&1 && [[ -s "${SBOM_FILE}" && -s "${SBOM_SIG_GPG}" ]]; then
  write_section "3.2 Local Classical GPG (RSA-3072) Verification"
  GPG_HOME_DIR="${PROOF_DIR}/gnupg"
  mkdir -p "${GPG_HOME_DIR}"
  chmod 700 "${GPG_HOME_DIR}"
  export GNUPGHOME="${GPG_HOME_DIR}"

  logged_cli "false" "false" gpg --batch --quiet --import "${GPG_PUB_FILE}"
  GPG_FPR="$(gpg --batch --with-colons --fingerprint 2>/dev/null | awk -F: '$1 == "fpr" {print $10; exit}' || true)"
  if [[ -n "${GPG_FPR}" ]]; then
    printf '%s:6:\n' "${GPG_FPR}" | gpg --batch --quiet --import-ownertrust 2>/dev/null || true
    gpg --batch --quiet --check-trustdb 2>/dev/null || true
    out_line "${C_DARK_GRAY}" "  [INFO] Imported GPG Fingerprint: ${GPG_FPR} (trust: ultimate)"
  fi

  GPG_OK=0
  logged_cli "true" "false" gpg --batch --verify "${SBOM_SIG_GPG}" "${SBOM_FILE}"
  [[ "${CLI_EXIT}" -eq 0 ]] && GPG_OK=$((GPG_OK + 1))
  if [[ -s "${CBOM_FILE}" && -s "${CBOM_SIG_GPG}" ]]; then
    logged_cli "true" "false" gpg --batch --verify "${CBOM_SIG_GPG}" "${CBOM_FILE}"
    [[ "${CLI_EXIT}" -eq 0 ]] && GPG_OK=$((GPG_OK + 1))
  fi
  (( GPG_OK > 0 )) && SIG_VERIFIED_PARTS+=("GPG (${GPG_OK}/2)")
else
  out_line "${C_DARK_YELLOW}" "  [INFO] Skipping local 'gpg --verify' (gpg missing or BOM signatures unavailable)."
fi

PYTHON_EXE=""
if [[ -x "${REPO_ROOT}/.venv/bin/python" ]]; then
  PYTHON_EXE="${REPO_ROOT}/.venv/bin/python"
elif command -v python3 >/dev/null 2>&1; then
  PYTHON_EXE="$(command -v python3)"
fi

if [[ -n "${PYTHON_EXE}" && -f "${PQC_VERIFY_SCRIPT}" && -s "${SBOM_FILE}" && -s "${SBOM_SIG_PQC}" ]]; then
  write_section "3.3 Local Post-Quantum NIST FIPS 204 (ML-DSA-65) Verification"
  PQC_OK=0
  logged_cli "true" "false" "${PYTHON_EXE}" "${PQC_VERIFY_SCRIPT}" "${SBOM_FILE}" "${SBOM_SIG_PQC}" "${PQC_PUB_FILE}"
  [[ "${CLI_EXIT}" -eq 0 ]] && PQC_OK=$((PQC_OK + 1))
  if [[ -s "${CBOM_FILE}" && -s "${CBOM_SIG_PQC}" ]]; then
    logged_cli "true" "false" "${PYTHON_EXE}" "${PQC_VERIFY_SCRIPT}" "${CBOM_FILE}" "${CBOM_SIG_PQC}" "${PQC_PUB_FILE}"
    [[ "${CLI_EXIT}" -eq 0 ]] && PQC_OK=$((PQC_OK + 1))
  fi
  (( PQC_OK > 0 )) && SIG_VERIFIED_PARTS+=("ML-DSA-65 (${PQC_OK}/2)")
fi

if (( ${#SIG_VERIFIED_PARTS[@]} > 0 )); then
  SIG_JOINED="$(IFS='+'; printf '%s' "${SIG_VERIFIED_PARTS[*]}" | sed 's/+/ + /g')"
  GATE_SIGNATURES="PASS (${SIG_JOINED})"
else
  GATE_SIGNATURES="WARN (no offline signatures verified)"
fi

wait_demo_page 5 "Stage 4 — Governance / GRC (FAQ #10 Step 2: Quarantine Reasons & Provenance)"

# ------------------------------------------------------------------------------
# STAGE 4: FAQ #10 Step 2 — Quarantined Versions, Block Reasons & Provenance
# ------------------------------------------------------------------------------
write_team_banner "${C_MAGENTA}" \
  "GOVERNANCE, RISK & COMPLIANCE (FAQ #10 STEP 2 — QUARANTINE & REASONS)" \
  "Audits why specific package versions were quarantined, tracks CVE severity and OSV/NVD links, and maintains tamper-evident HMAC provenance." \
  "When a team asks 'why was my package version blocked with HTTP 451?', GRC queries /catalog/advisories and /audit/activity to show exact CVE IDs, CVSS scores, ClamAV/archive block reasons, and the verified safe replacement." \
  "Full visibility into every blocked or quarantined software version across PyPI, Maven, and OCI." \
  "" \
  "List quarantined versions with exact CVE IDs, CVSS scores & severity" \
  "Inspect real-time BLOCKED events (ClamAV, Zip-Slip, CVSS >= 7.0) in /audit/activity" \
  "Verify tamper-evident HMAC-SHA384 provenance records in /audit/provenance"
write_banner "STAGE 4 — QUARANTINED VERSIONS, BLOCK REASONS & PROVENANCE LEDGER"

ADV_FILE="${PROOF_DIR}/catalog-advisories.json"
write_section "4.1 Target Component Advisories & Quarantine Reasons (/catalog/advisories)"
logged_http_request "${REGISTRY_URL}/catalog/advisories?ecosystem=${ECOSYSTEM}&component=${ENC_COMP}" "${RAW_JSON}" 25 "${ADV_FILE}"

ADV_COUNT=0
ADV_GUIDANCE=""
if [[ "${HTTP_STATUS}" == "200" && -s "${ADV_FILE}" ]]; then
  ADV_COUNT="$(jq -r '.count // 0' "${ADV_FILE}")"
  write_kv "Component Advisories" "${ADV_COUNT}" "$( (( ADV_COUNT == 0 )) && echo "${C_GREEN}" || echo "${C_RED}" )"
  if (( ADV_COUNT > 0 )); then
    while IFS=$'\t' read -r a_ver a_stat a_sev a_cvss a_cves a_sup a_guid; do
      [[ -z "${a_ver}" ]] && continue
      write_kv "Quarantined [${a_ver}]" "[${a_sev}] CVSS=${a_cvss} | status=${a_stat} | CVEs=${a_cves}" "${C_RED}"
      write_kv "  Safe Replacement" "${a_sup:-none cached yet}" "${C_GREEN}"
      write_kv "  Guidance"         "${a_guid}" "${C_CYAN}"
      [[ -z "${ADV_GUIDANCE}" && -n "${a_guid}" ]] && ADV_GUIDANCE="${a_guid}"
      [[ -z "${SAFE_VERSION}" && -n "${a_sup}" ]] && SAFE_VERSION="${a_sup}"
    done < <(jq -r '(.advisories // [])[] | [(.version // ""), (.status // ""), (.severity // ""), ((.max_cvss // 0)|tostring), ((.cve_ids // []) | join(", ")), (.superseded_by // ""), (.remediation_guidance // "")] | @tsv' "${ADV_FILE}")
    GATE_QUARANTINE="WARN (${ADV_COUNT} quarantined/vulnerable versions — upgrade required)"
  else
    GATE_QUARANTINE="PASS (0 active advisories for ${COMPONENT_NAME})"
  fi
fi

if (( ADV_COUNT == 0 )); then
  write_section "4.1b Catalog-Wide Quarantined Snapshot (All Ecosystems — Demo Reference)"
  ALL_ADV_FILE="${PROOF_DIR}/all-advisories.json"
  logged_http_request "${REGISTRY_URL}/catalog/advisories?limit=5" "${RAW_JSON}" 20 "${ALL_ADV_FILE}"
  if [[ "${HTTP_STATUS}" == "200" && -s "${ALL_ADV_FILE}" ]]; then
    ALL_CNT="$(jq -r '.count // 0' "${ALL_ADV_FILE}")"
    write_kv "Catalog Quarantined" "${ALL_CNT} total active advisories across PyPI/Maven/OCI" "${C_CYAN}"
    while IFS=$'\t' read -r a_eco a_comp a_ver a_sev a_cvss a_cves a_sup; do
      [[ -z "${a_comp}" ]] && continue
      write_kv "${a_eco}:${a_comp}@${a_ver}" "[${a_sev} ${a_cvss}] ${a_cves} -> safe: ${a_sup:-none}" "${C_YELLOW}"
    done < <(jq -r '(.advisories // [])[0:5][] | [(.ecosystem // ""), (.component // ""), (.version // ""), (.severity // ""), ((.max_cvss // 0)|tostring), ((.cve_ids // []) | join(", ")), (.superseded_by // "")] | @tsv' "${ALL_ADV_FILE}")
  fi
fi

write_section "4.2 Real-Time Pull-Through Block Reasons (/audit/activity)"
ACT_FILE="${PROOF_DIR}/audit-activity.json"
logged_http_request "${REGISTRY_URL}/audit/activity?limit=25" "${RAW_JSON}" 20 "${ACT_FILE}"
if [[ "${HTTP_STATUS}" == "200" && -s "${ACT_FILE}" ]]; then
  BLK_CNT="$(jq -r '[(.events // [])[] | select((.event // "") | test("BLOCKED|QUARANTINED"))] | length' "${ACT_FILE}")"
  write_kv "Recent Block Events" "${BLK_CNT} (in latest 25 activity events)" "$( (( BLK_CNT > 0 )) && echo "${C_YELLOW}" || echo "${C_GREEN}" )"
  if (( BLK_CNT > 0 )); then
    while IFS=$'\t' read -r ts ev eco comp ver det; do
      write_kv "${ev}" "${ts} | ${eco}:${comp}@${ver} — ${det}" "${C_YELLOW}"
    done < <(jq -r '[(.events // [])[] | select((.event // "") | test("BLOCKED|QUARANTINED"))][0:5][] | [(.timestamp // ""), (.event // ""), (.ecosystem // ""), (.component // ""), (.version // ""), (.details // "")] | @tsv' "${ACT_FILE}")
  fi
fi

write_section "4.3 Tamper-Evident HMAC-SHA384 Provenance Ledger (/audit/provenance)"
logged_http_request "${REGISTRY_URL}/audit/provenance?limit=500" "false" 20
if [[ "${HTTP_STATUS}" == "200" && -s "${HTTP_BODY_FILE}" && -n "${ARTIFACT_SHA256}" ]]; then
  PROV_MATCH="${PROOF_DIR}/prov-match.json"
  jq --arg sha "${ARTIFACT_SHA256}" '[(.records // [])[] | select(.sha256 == $sha)] | last // empty' "${HTTP_BODY_FILE}" > "${PROV_MATCH}"
  if [[ -s "${PROV_MATCH}" ]]; then
    out_line "${C_GREEN}" "  [MATCHED PROVENANCE RECORD]"
    write_kv "Timestamp"    "$(jq -r '.timestamp // "n/a"' "${PROV_MATCH}")"
    write_kv "Artifact"     "$(jq -r '.artifact // "n/a"' "${PROV_MATCH}")"
    write_kv "ClamAV / CVE" "$(jq -r '(.clamav_status // "n/a") + " | " + (.cve_status // "n/a")' "${PROV_MATCH}")" "${C_GREEN}"
    write_kv "PQC Status"   "$(jq -r '.pqc_status // "n/a"' "${PROV_MATCH}")" "${C_CYAN}"
  else
    out_line "${C_YELLOW}" "  [WARN] No provenance record matched sha256:${ARTIFACT_SHA256} in latest 500 entries."
  fi
fi

wait_demo_page 6 "Stage 5 — Cross-Team Handoff (FAQ #10 Step 3: Safe Upgrades & 6-Gate Summary)"

# ------------------------------------------------------------------------------
# STAGE 5: FAQ #10 Step 3 — Safe Upgrade Recommendations & 6-Gate Summary
# ------------------------------------------------------------------------------
write_team_banner "${C_CYAN}" \
  "CROSS-TEAM HANDOFF (FAQ #10 STEP 3 — SAFE LOCAL PACKAGE BUMPS)" \
  "Turns security findings into immediate, copy-pasteable dependency upgrades for Python, Java, and container teams." \
  "With all 6 gates evaluated, developers receive the exact verified clean version to bump in pyproject.toml, pom.xml, or Dockerfile—plus the remediation command if a fresh upstream release must be scanned first." \
  "Closing the loop from HTTP 451 quarantine to verified, dual-signed safe package upgrades in minutes." \
  "Apply Safe Version Bump -> uv / pip / mvn / pinned @sha256:" \
  "Bump local manifests to Gatekeeper's verified CLEAN version" \
  "Use catalog_frontend.py --remediate --wait if no clean version is cached yet" \
  "Subscribe via /catalog/advisories/dashboard or /catalog/advisories.rss"
write_banner "STAGE 5 — SAFE UPGRADE RECOMMENDATIONS & 6-GATE APPROVAL SUMMARY"

if [[ -n "${SAFE_VERSION}" ]]; then
  GATE_UPGRADE="PASS (recommended safe version: ${SAFE_VERSION})"
else
  GATE_UPGRADE="WARN (no clean cached version — run --remediate --wait)"
fi

out_line "${C_WHITE}" "$(printf '  %-20s  %s' 'Gate' 'Result')"
out_line "${C_DARK_GRAY}" "$(printf '  %-20s  %s' '--------------------' '----------------------------------------------------')"

print_gate_row() {
  local gname="$1"
  local gval="$2"
  local gcol="${C_YELLOW}"
  if [[ "${gval}" == PASS* ]]; then
    gcol="${C_GREEN}"
  elif [[ "${gval}" == FAIL* || "${gval}" == BLOCKED* ]]; then
    gcol="${C_RED}"
  fi
  out_line "${gcol}" "$(printf '  %-20s  %s' "${gname}" "${gval}")"
}

print_gate_row "ComponentCatalog"   "${GATE_CATALOG}"
print_gate_row "SbomVerified"       "${GATE_SBOM}"
print_gate_row "CbomVerified"       "${GATE_CBOM}"
print_gate_row "SignaturesVerified" "${GATE_SIGNATURES}"
print_gate_row "QuarantineAudited"  "${GATE_QUARANTINE}"
print_gate_row "SafeUpgradeReady"   "${GATE_UPGRADE}"

out_line "" ""
out_line "${C_YELLOW}" "  RECOMMENDED LOCAL PACKAGE BUMP (FAQ #10 STEP 3):"
if [[ -n "${SAFE_VERSION}" ]]; then
  case "${ECOSYSTEM}" in
    pypi)
      out_line "${C_GREEN}" "    uv add '${COMPONENT_NAME}>=${SAFE_VERSION}'"
      out_line "${C_GREEN}" "    pip install '${COMPONENT_NAME}==${SAFE_VERSION}'"
      ;;
    maven)
      out_line "${C_GREEN}" "    Update ${COMPONENT_NAME} <version>${SAFE_VERSION}</version> in pom.xml / build.gradle"
      ;;
    oci)
      out_line "${C_GREEN}" "    Pull clean tag ${COMPONENT_NAME}:${SAFE_VERSION}, run 'oras resolve', and pin @sha256:..."
      ;;
  esac
else
  out_line "${C_YELLOW}" "    No clean version is cached yet. Trigger auto-remediation to fetch, scan & dual-sign the newest clean upstream release:"
  out_line "${C_CYAN}"   "    GATEKEEPER_ADMIN_TOKEN=\"<token>\" python3 scripts/catalog_frontend.py --url ${REGISTRY_URL} --ecosystem ${ECOSYSTEM} --components ${COMPONENT_NAME} --remediate --wait"
fi

DASHBOARD_URL="${REGISTRY_URL}/catalog/advisories/dashboard"
out_line "" ""
out_line "${C_YELLOW}" "  SECURITY ADVISORY CENTER (OPERATOR BROWSER UI — POWERED BY HARBOR + GATEKEEPER):"
out_line "${C_GRAY}"   "    Built on top of open-source CNCF Harbor (OCI/ORAS storage & referrers), Gatekeeper's"
out_line "${C_GRAY}"   "    zero-JS HTML dashboard unifies PyPI, Maven & OCI with KPI cards, CRITICAL/HIGH badges,"
out_line "${C_GRAY}"   "    clickable OSV/NVD links, and clean UPGRADE_TO targets for any operator."
out_line "${C_GRAY}"   "    URL                : ${DASHBOARD_URL}"
out_line "${C_GRAY}"   "    RSS 2.0 Feed       : ${REGISTRY_URL}/catalog/advisories.rss"
out_line "${C_CYAN}"   "    Open on Linux      : xdg-open \"${DASHBOARD_URL}\""
out_line "${C_CYAN}"   "    Open on macOS      : open \"${DASHBOARD_URL}\""
out_line "${C_CYAN}"   "    Open on Windows PS : Start-Process \"${DASHBOARD_URL}\""

if [[ "${OPEN_DASHBOARD}" == "true" ]]; then
  out_line "${C_GREEN}" "  [BROWSER] Launching Security Advisory Center UI: ${DASHBOARD_URL}"
  if command -v xdg-open >/dev/null 2>&1; then
    xdg-open "${DASHBOARD_URL}" >/dev/null 2>&1 &
  elif command -v open >/dev/null 2>&1; then
    open "${DASHBOARD_URL}" >/dev/null 2>&1 &
  elif command -v cmd.exe >/dev/null 2>&1; then
    cmd.exe /c start "" "${DASHBOARD_URL}" >/dev/null 2>&1 &
  else
    out_line "${C_YELLOW}" "  [WARN] No browser launcher (xdg-open/open/cmd.exe) found; open ${DASHBOARD_URL} manually."
  fi
fi

if [[ "${KEEP_PROOF_DIR}" == "true" ]]; then
  out_line "${C_CYAN}" "  Proof Artifacts    : ${PROOF_DIR}"
fi
