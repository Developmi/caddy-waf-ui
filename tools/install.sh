#!/usr/bin/env bash
# ==============================================================================
# Master Tooling Installer (Developmi / Miguel-DevOps Standard)
# Auto-detects project stack and installs pinned binaries with SHA-256 validation.
# Pins and evidence lists come ONLY from tools/versions.mk. Ambient variables named
# like a pin (*_VERSION, *_SHA256_*, or defined there) are ignored (and reported): an environment must never override a checksum.
# The only environment control is REINSTALL=1.
# ==============================================================================

set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="$ROOT/tools/bin"
VERSIONS_MK="$ROOT/tools/versions.mk"

mkdir -p "$BIN"

WORK="$(mktemp -d)"
trap 'rm -rf "${WORK:?}"' EXIT

# Colors
GREEN='\033[0;32m'
CYAN='\033[0;36m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
BOLD='\033[1m'
NC='\033[0m'

log_ok()   { echo -e "${GREEN}[OK]${NC}    $*"; }
log_info() { echo -e "${CYAN}[INFO]${NC}  $*"; }
log_warn() { echo -e "${YELLOW}[WARN]${NC}  $*"; }
log_err()  { echo -e "${RED}[ERROR]${NC} $*" >&2; }
log_step() { echo -e "\n${BOLD}${CYAN}==> $*${NC}"; }

# Single source of truth: tools/versions.mk, and nothing else. The names to scrub
# are derived, not listed by hand: every variable that tools/versions.mk defines
# (reported when the ambient value differs from the file), plus, silently, any
# other *_VERSION / *_SHA256_* name so an ambient pin for a tool the file does not
# pin can never be used. A hostile or stale environment therefore cannot swap a
# version, a hash or an evidence list. `make` exports the same values it read
# from the file; those are identical and not reported.
load_versions() {
    local name line key value file_keys saved scrubbed="" amb
    if [[ ! -f "$VERSIONS_MK" ]]; then
        log_err "tools/versions.mk not found. Run 'make tools' from the repository root."
        exit 1
    fi
    file_keys="$(sed -n 's/^\([A-Z][A-Z0-9_]*\)[[:space:]]*:=.*/\1/p' "$VERSIONS_MK")"
    while IFS= read -r name; do
        case "$name" in
            BASH_*) continue ;;
            *_VERSION | *_SHA256_*) ;;
            *)
                case $'\n'"$file_keys"$'\n' in
                    *$'\n'"$name"$'\n'*) ;;
                    *) continue ;;
                esac
                ;;
        esac
        case $'\n'"$file_keys"$'\n' in
            *$'\n'"$name"$'\n'*)
                printf -v "AMBIENT_$name" '%s' "${!name}"
                scrubbed="$scrubbed $name"
                ;;
        esac
        unset "$name"
    done < <(compgen -e)
    while IFS= read -r line; do
        if [[ "$line" =~ ^([A-Z][A-Z0-9_]*)[[:space:]]*:=[[:space:]]*([^[:space:]#]+) ]]; then
            key="${BASH_REMATCH[1]}"
            value="${BASH_REMATCH[2]}"
            [[ "$key" == EVIDENCE_* ]] && continue
            printf -v "$key" '%s' "$value"
        fi
    done <"$VERSIONS_MK"
    for name in $scrubbed; do
        amb="AMBIENT_$name"
        saved="${!amb}"
        if [[ "$name" == EVIDENCE_* ]]; then
            value="$(sed -n "s/^${name}[[:space:]]*:=[[:space:]]*//p" "$VERSIONS_MK" | head -1)"
        else
            value="${!name:-}"
        fi
        if [[ "$saved" != "$value" ]]; then
            log_warn "Ignoring ambient environment variable ${name}: pins are read only from tools/versions.mk"
        fi
        unset "$amb"
    done
}

load_versions

# Universal tools: a missing pin is a hard error. Conditional tools are checked
# by their installer.
for v in TRIVY COSIGN SYFT REKOR VEXCTL JQ YQ SHELLCHECK; do
    key="${v}_VERSION"
    if [[ -z "${!key:-}" ]]; then
        log_err "${key} is not defined in tools/versions.mk. Use 'make tools' or fix the file."
        exit 1
    fi
done

OS="$(uname -s)"
ARCH="$(uname -m)"

case "$OS" in
    Linux) OS=linux ;;
    Darwin) OS=darwin ;;
    *)
        log_err "Unsupported OS: $OS"
        exit 1
        ;;
esac

case "$ARCH" in
    x86_64 | amd64) ARCH=amd64 ;;
    arm64 | aarch64) ARCH=arm64 ;;
    *)
        log_err "Unsupported architecture: $ARCH"
        exit 1
        ;;
esac

PLAT="$(printf '%s_%s' "$OS" "$ARCH" | tr '[:lower:]' '[:upper:]')"

# Stamp: tools/bin/.<tool>.version. Line 1 is the pin the binary was installed at;
# each following line is `<sha256>  <binary>` of an installed binary (sha256sum
# format). A missing or different version, a symlink, a binary whose hash differs
# from the stamp, or REINSTALL=1 forces a reinstall; `make doctor` re-hashes the
# binaries too, because a tampered binary can fake its own --version output.
# Limit: the stamp sits next to the binaries, so it detects accidental damage and
# naive tampering, not an attacker who rewrites both (pins in versions.mk are the
# trust anchor; release checksums are verified at install time).
stamp_file() { printf '%s/.%s.version' "$BIN" "$1"; }

hash_file() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1" | awk '{print $1}'
    else
        log_err "Neither sha256sum nor shasum found on host"
        exit 1
    fi
}

# is_current <tool> <version> [extra-binary...]
is_current() {
    local tool="$1" version="$2" stamp b h name
    shift 2
    stamp="$(stamp_file "$tool")"
    if [[ "${REINSTALL:-}" = "1" ]]; then
        rm -f "${BIN:?}/${tool:?}" "$stamp"
        for b in "$@"; do rm -f "${BIN:?}/${b:?}"; done
        return 1
    fi
    for b in "$tool" "$@"; do
        [[ -x "$BIN/$b" && ! -L "$BIN/$b" ]] || return 1
    done
    [[ -f "$stamp" && "$(sed -n 1p "$stamp")" == "$version" ]] || return 1
    for b in "$tool" "$@"; do
        h=""
        while read -r h name; do
            [[ "$name" == "$b" ]] && break
            h=""
        done < <(tail -n +2 "$stamp")
        [[ -n "$h" && "$(hash_file "$BIN/$b")" == "$h" ]] || return 1
    done
}

begin_install() { rm -f "$(stamp_file "$1")" "${BIN:?}/${1:?}"; }

# write_stamp <tool> <version> <binary>...
write_stamp() {
    local tool="$1" version="$2" b
    shift 2
    {
        printf '%s\n' "$version"
        for b in "$@"; do printf '%s  %s\n' "$(hash_file "$BIN/$b")" "$b"; done
    } >"$(stamp_file "$tool")"
}

expected_sha() {
    local var value
    var="${1}_SHA256_${PLAT}"
    value="${!var:-}"
    if [[ -z "$value" ]]; then
        log_err "${var} is not defined in tools/versions.mk (no published asset for ${OS}/${ARCH}?)"
        exit 1
    fi
    printf '%s' "$value"
}

verify_sha256() {
    local file="$1"
    local expected="$2"
    local actual
    if command -v sha256sum >/dev/null 2>&1; then
        actual="$(sha256sum "$file" | awk '{print $1}')"
    elif command -v shasum >/dev/null 2>&1; then
        actual="$(shasum -a 256 "$file" | awk '{print $1}')"
    else
        log_err "Neither sha256sum nor shasum found on host"
        exit 1
    fi
    if [[ "$actual" != "$expected" ]]; then
        rm -f "$file"
        log_err "SHA256 mismatch for $(basename "$file")"
        log_err "  expected: ${expected}"
        log_err "  actual:   ${actual}"
        exit 1
    fi
    log_ok "sha256 verified: $(basename "$file")"
}

download() {
    curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 --retry 3 "$1" -o "$2"
}

# install_asset <tool> <PREFIX> <url> <raw|tar|zip> <member:binary>...
# Downloads one release asset, verifies it against the pin in versions.mk and
# installs each member into tools/bin under its binary name. For raw assets the
# member is ignored (use "-:<binary>").
install_asset() {
    local tool="$1" prefix="$2" url="$3" fmt="$4"
    shift 4
    local vkey="${prefix}_VERSION" version dir file spec member bin
    local extra=()
    version="${!vkey:-}"
    if [[ -z "$version" ]]; then
        log_err "${vkey} is not defined in tools/versions.mk"
        exit 1
    fi
    for spec in "$@"; do
        bin="${spec#*:}"
        [[ "$bin" == "$tool" ]] || extra+=("$bin")
    done
    if is_current "$tool" "$version" ${extra[@]+"${extra[@]}"}; then
        return
    fi
    begin_install "$tool"
    for bin in ${extra[@]+"${extra[@]}"}; do rm -f "${BIN:?}/${bin:?}"; done

    log_info "Installing ${tool} v${version}..."

    dir="$(mktemp -d "$WORK/${tool}.XXXXXX")"
    file="$dir/${url##*/}"
    download "$url" "$file"
    verify_sha256 "$file" "$(expected_sha "$prefix")"

    case "$fmt" in
        raw) ;;
        tar) tar -xz -C "$dir" -f "$file" ;;
        zip)
            if ! command -v unzip >/dev/null 2>&1; then
                log_err "unzip is required on the host to unpack ${tool} (its release ships only .zip)"
                exit 1
            fi
            unzip -q -o "$file" -d "$dir"
            ;;
    esac
    for spec in "$@"; do
        member="${spec%%:*}"
        bin="${spec#*:}"
        if [[ "$fmt" == "raw" ]]; then
            install "$file" "$BIN/$bin"
        else
            if [[ ! -f "$dir/$member" ]]; then
                log_err "Expected '${member}' inside the ${tool} archive; layout changed upstream?"
                exit 1
            fi
            install "$dir/$member" "$BIN/$bin"
        fi
    done
    write_stamp "$tool" "$version" "$tool" ${extra[@]+"${extra[@]}"}
    log_ok "${tool} ${version} ready in $BIN/${tool}"
}

gh_dl() { printf 'https://github.com/%s/releases/download/%s' "$1" "$2"; }

# ------------------------------------------------------------------------------
# Installers for Individual Tools
# No host reuse: a host binary bypasses the pinned version and checksum.
# tools/bin/<tool> is always the verified, pinned artifact.
# ------------------------------------------------------------------------------

install_trivy() {
    local os_title arch_title
    case "$OS" in linux) os_title="Linux" ;; darwin) os_title="macOS" ;; esac
    case "$ARCH" in amd64) arch_title="64bit" ;; arm64) arch_title="ARM64" ;; esac
    install_asset trivy TRIVY \
        "$(gh_dl aquasecurity/trivy "v${TRIVY_VERSION}")/trivy_${TRIVY_VERSION}_${os_title}-${arch_title}.tar.gz" \
        tar trivy:trivy
}

install_actionlint() {
    : "${ACTIONLINT_VERSION:?ACTIONLINT_VERSION not set in tools/versions.mk}"
    install_asset actionlint ACTIONLINT \
        "$(gh_dl rhysd/actionlint "v${ACTIONLINT_VERSION}")/actionlint_${ACTIONLINT_VERSION}_${OS}_${ARCH}.tar.gz" \
        tar actionlint:actionlint
}

install_zizmor() {
    : "${ZIZMOR_VERSION:?ZIZMOR_VERSION not set in tools/versions.mk}"
    local triple
    case "$OS-$ARCH" in
        linux-amd64)  triple="x86_64-unknown-linux-gnu" ;;
        linux-arm64)  triple="aarch64-unknown-linux-gnu" ;;
        darwin-amd64) triple="x86_64-apple-darwin" ;;
        darwin-arm64) triple="aarch64-apple-darwin" ;;
    esac
    install_asset zizmor ZIZMOR \
        "$(gh_dl zizmorcore/zizmor "v${ZIZMOR_VERSION}")/zizmor-${triple}.tar.gz" \
        tar zizmor:zizmor
}

install_cosign() {
    install_asset cosign COSIGN \
        "$(gh_dl sigstore/cosign "v${COSIGN_VERSION}")/cosign-${OS}-${ARCH}" \
        raw -:cosign
}

install_syft() {
    install_asset syft SYFT \
        "$(gh_dl anchore/syft "v${SYFT_VERSION}")/syft_${SYFT_VERSION}_${OS}_${ARCH}.tar.gz" \
        tar syft:syft
}

install_rekor() {
    install_asset rekor-cli REKOR \
        "$(gh_dl sigstore/rekor "v${REKOR_VERSION}")/rekor-cli-${OS}-${ARCH}" \
        raw -:rekor-cli
}

install_vexctl() {
    install_asset vexctl VEXCTL \
        "$(gh_dl openvex/vexctl "v${VEXCTL_VERSION}")/vexctl-${OS}-${ARCH}" \
        raw -:vexctl
}

install_jq() {
    local os_name="$OS"
    [[ "$OS" == "darwin" ]] && os_name="macos"
    install_asset jq JQ \
        "$(gh_dl jqlang/jq "jq-${JQ_VERSION}")/jq-${os_name}-${ARCH}" \
        raw -:jq
}

install_yq() {
    install_asset yq YQ \
        "$(gh_dl mikefarah/yq "v${YQ_VERSION}")/yq_${OS}_${ARCH}" \
        raw -:yq
}

install_shellcheck() {
    local arch_name
    case "$ARCH" in amd64) arch_name="x86_64" ;; arm64) arch_name="aarch64" ;; esac
    install_asset shellcheck SHELLCHECK \
        "$(gh_dl koalaman/shellcheck "v${SHELLCHECK_VERSION}")/shellcheck-v${SHELLCHECK_VERSION}.${OS}.${arch_name}.tar.gz" \
        tar "shellcheck-v${SHELLCHECK_VERSION}/shellcheck:shellcheck"
}

install_hadolint() {
    : "${HADOLINT_VERSION:?HADOLINT_VERSION not set in tools/versions.mk}"
    local file
    case "$OS-$ARCH" in
        linux-amd64)  file="hadolint-linux-x86_64" ;;
        linux-arm64)  file="hadolint-linux-arm64" ;;
        darwin-amd64) file="hadolint-macos-x86_64" ;;
        darwin-arm64) file="hadolint-macos-arm64" ;;
    esac
    install_asset hadolint HADOLINT \
        "$(gh_dl hadolint/hadolint "v${HADOLINT_VERSION}")/${file}" \
        raw -:hadolint
}

install_sops() {
    : "${SOPS_VERSION:?SOPS_VERSION not set in tools/versions.mk}"
    install_asset sops SOPS \
        "$(gh_dl getsops/sops "v${SOPS_VERSION}")/sops-v${SOPS_VERSION}.${OS}.${ARCH}" \
        raw -:sops
}

install_age() {
    : "${AGE_VERSION:?AGE_VERSION not set in tools/versions.mk}"
    install_asset age AGE \
        "$(gh_dl FiloSottile/age "v${AGE_VERSION}")/age-v${AGE_VERSION}-${OS}-${ARCH}.tar.gz" \
        tar age/age:age age/age-keygen:age-keygen
}

install_uv() {
    : "${UV_VERSION:?UV_VERSION not set in tools/versions.mk}"
    local triple
    case "$OS-$ARCH" in
        linux-amd64)  triple="x86_64-unknown-linux-gnu" ;;
        linux-arm64)  triple="aarch64-unknown-linux-gnu" ;;
        darwin-amd64) triple="x86_64-apple-darwin" ;;
        darwin-arm64) triple="aarch64-apple-darwin" ;;
    esac
    install_asset uv UV \
        "$(gh_dl astral-sh/uv "${UV_VERSION}")/uv-${triple}.tar.gz" \
        tar "uv-${triple}/uv:uv"
}

install_tofu() {
    : "${TOFU_VERSION:?TOFU_VERSION not set in tools/versions.mk}"
    install_asset tofu TOFU \
        "$(gh_dl opentofu/opentofu "v${TOFU_VERSION}")/tofu_${TOFU_VERSION}_${OS}_${ARCH}.tar.gz" \
        tar tofu:tofu
}

install_tflint() {
    : "${TFLINT_VERSION:?TFLINT_VERSION not set in tools/versions.mk}"
    install_asset tflint TFLINT \
        "$(gh_dl terraform-linters/tflint "v${TFLINT_VERSION}")/tflint_${OS}_${ARCH}.zip" \
        zip tflint:tflint
}

install_golangci() {
    : "${GOLANGCI_VERSION:?GOLANGCI_VERSION not set in tools/versions.mk}"
    install_asset golangci-lint GOLANGCI \
        "$(gh_dl golangci/golangci-lint "v${GOLANGCI_VERSION}")/golangci-lint-${GOLANGCI_VERSION}-${OS}-${ARCH}.tar.gz" \
        tar "golangci-lint-${GOLANGCI_VERSION}-${OS}-${ARCH}/golangci-lint:golangci-lint"
}

install_goftw() {
    : "${GOFTW_VERSION:?GOFTW_VERSION not set in tools/versions.mk}"
    install_asset go-ftw GOFTW \
        "$(gh_dl coreruleset/go-ftw "v${GOFTW_VERSION}")/ftw_${GOFTW_VERSION}_${OS}_${ARCH}.tar.gz" \
        tar ftw:go-ftw
}

# govulncheck ships no release binaries: it is built from the pinned module
# version. Integrity comes from the Go checksum database (sum.golang.org),
# which `go install` enforces; GOSUMDB and friends are forced so the
# environment cannot turn verification off. The host go is only a bootstrap
# (GO_MIN_BOOTSTRAP); the exact Go version comes from go.mod's `toolchain`.
install_govulncheck() {
    : "${GOVULNCHECK_VERSION:?GOVULNCHECK_VERSION not set in tools/versions.mk}"
    : "${GO_MIN_BOOTSTRAP:?GO_MIN_BOOTSTRAP not set in tools/versions.mk}"
    is_current govulncheck "$GOVULNCHECK_VERSION" && return

    local gover major minor need_major need_minor
    if ! command -v go >/dev/null 2>&1; then
        log_err "go >= ${GO_MIN_BOOTSTRAP} is required on the host to install govulncheck (bootstrap only)."
        exit 1
    fi
    gover="$(go version)"
    if [[ "$gover" =~ go([0-9]+)\.([0-9]+) ]]; then
        major="${BASH_REMATCH[1]}"
        minor="${BASH_REMATCH[2]}"
    else
        log_err "Cannot parse host go version from: ${gover}"
        exit 1
    fi
    need_major="${GO_MIN_BOOTSTRAP%%.*}"
    need_minor="${GO_MIN_BOOTSTRAP#*.}"
    if ((major < need_major || (major == need_major && minor < need_minor))); then
        log_err "Host go ${major}.${minor} is older than GO_MIN_BOOTSTRAP ${GO_MIN_BOOTSTRAP}; upgrade the host go."
        exit 1
    fi

    begin_install govulncheck
    log_info "Installing govulncheck ${GOVULNCHECK_VERSION} (go install; Go checksum DB verifies the module)..."
    (
        cd "$WORK"
        # env: only these Go variables are set; GOENV=off ignores the user's go env file,
        # GOPROXY has no `direct` fallback, GOSUMDB is forced, every opt-out is emptied.
        env -i PATH="$PATH" HOME="$HOME" GOCACHE="${GOCACHE:-$HOME/.cache/go-build}" GOMODCACHE="${GOMODCACHE:-$HOME/go/pkg/mod}" GOBIN="$BIN" GOENV=off GOWORK=off GOTOOLCHAIN=local GOPROXY="https://proxy.golang.org" \
            GOSUMDB="sum.golang.org" GOINSECURE="" GONOSUMDB="" GONOSUMCHECK="" GONOPROXY="" GOPRIVATE="" GOFLAGS="" \
            go install "golang.org/x/vuln/cmd/govulncheck@${GOVULNCHECK_VERSION}"
    )
    write_stamp govulncheck "$GOVULNCHECK_VERSION" govulncheck
    log_ok "govulncheck ${GOVULNCHECK_VERSION} ready in $BIN/govulncheck (Go checksum DB verified)"
}

# ------------------------------------------------------------------------------
# Auto-detection Routines
# ------------------------------------------------------------------------------

# Evidence: the pathspec lists live in tools/versions.mk (EVIDENCE_*), the same
# ones every Makefile condition reads. Fail closed: outside a git work tree, when
# git errors, or when a list is empty or missing, the installer stops with an
# error; it never reads a failure as "no evidence".
require_work_tree() {
    if ! git -C "$ROOT" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
        log_err "Not inside a git work tree (or git refuses it, e.g. safe.directory): tracked-file evidence is unavailable."
        exit 1
    fi
}

# tracked_any EVIDENCE_NAME...  (true when any listed pathspec matches a tracked file)
tracked_any() {
    local var raw spec out
    local -a specs
    for var in "$@"; do
        raw="$(sed -n "s/^${var}[[:space:]]*:=[[:space:]]*//p" "$VERSIONS_MK" | head -1)"
        if [[ -z "$raw" ]]; then
            log_err "${var} is missing or empty in tools/versions.mk (evidence lists are mandatory)."
            exit 1
        fi
        specs=()
        while IFS= read -r spec; do specs+=("$spec"); done < <(printf '%s\n' "$raw" | xargs -n1)
        out="$(git -C "$ROOT" ls-files -- "${specs[@]}")" || {
            log_err "git ls-files failed while evaluating ${var}."
            exit 1
        }
        [[ -z "$out" ]] || return 0
    done
    return 1
}

detect_and_install() {
    log_step "1. Universal Toolchain (trivy, cosign, syft, rekor-cli, vexctl, jq, yq, shellcheck)"
    install_trivy
    install_cosign
    install_syft
    install_rekor
    install_vexctl
    install_jq
    install_yq
    install_shellcheck

    log_step "2. Dynamic Stack Detection & Tooling"
    local detected_any=0

    require_work_tree

    # GitHub Actions
    if tracked_any EVIDENCE_WORKFLOWS; then
        log_info "Evidence: GitHub workflows tracked -> enabling actionlint and zizmor"
        install_actionlint
        install_zizmor
        detected_any=1
    fi

    # Docker / Containers: hadolint needs a Dockerfile/Containerfile; compose files
    # alone only add scan-base targets (trivy and yq are universal).
    if tracked_any EVIDENCE_DOCKERFILE; then
        log_info "Evidence: Dockerfile/Containerfile tracked -> enabling hadolint"
        install_hadolint
        detected_any=1
    fi
    if tracked_any EVIDENCE_COMPOSE; then
        log_info "Evidence: compose file tracked -> scan-base covers its image: references (trivy, yq)"
        detected_any=1
    fi

    # Go detection
    if tracked_any EVIDENCE_GO; then
        log_info "Evidence: go.mod tracked -> enabling golangci-lint and govulncheck"
        install_golangci
        install_govulncheck
        detected_any=1
    fi

    # Caddy WAF / Coraza detection
    if tracked_any EVIDENCE_WAF; then
        log_info "Evidence: Caddy WAF / Coraza files tracked -> enabling go-ftw test runner"
        install_goftw
        detected_any=1
    fi

    # Python or Ansible detection (uv runs yamllint and ansible-lint from the lock file)
    if tracked_any EVIDENCE_PY EVIDENCE_ANSIBLE; then
        log_info "Evidence: Python or Ansible project detected -> enabling uv"
        install_uv
        detected_any=1
    fi

    # Node.js / TypeScript detection (pnpm is a host tool by decision)
    if tracked_any EVIDENCE_NODE; then
        log_info "Evidence: Node/TypeScript project detected (package.json)"
        if command -v pnpm >/dev/null 2>&1; then
            log_ok "pnpm is available ($(pnpm --version 2>/dev/null || echo 'installed')) -> TypeScript linters execute via 'pnpm exec'"
        else
            log_warn "package.json detected but 'pnpm' is not installed on host."
        fi
        detected_any=1
    fi

    # Encrypted secrets detection (sops and age are pinned in tools/bin; never taken from the host)
    if tracked_any EVIDENCE_SOPS; then
        log_info "Evidence: SOPS / encrypted files tracked -> enabling sops and age (make check-encrypted)"
        install_sops
        install_age
        detected_any=1
    fi

    # IaC detection
    if tracked_any EVIDENCE_TF; then
        log_info "Evidence: Terraform/OpenTofu files tracked (*.tf) -> enabling tofu and tflint"
        install_tofu
        install_tflint
        detected_any=1
    fi

    # Unclear scenario / fallback
    if [[ "$detected_any" -eq 0 ]]; then
        log_warn "No specific application runtime detected (pure docs, scripts, or minimal repo)."
        log_info "Universal tools are fully operational in tools/bin/"
    fi

    echo
    log_ok "All required development tools are verified and ready in $BIN"
}

detect_and_install
