# ==============================================================================
# Makefile - caddy-waf-ui (Developmi standard)
# Contract: make-toolchain-contract.md. Owner: pipeline-engineer.
# Every CI step that runs a check calls one of these targets.
# ==============================================================================

-include tools/versions.mk
.EXPORT_ALL_VARIABLES:

SHELL       := /usr/bin/env bash
.SHELLFLAGS := -eu -o pipefail -c
TOOLS       := tools/bin

# Zero trust: trivy, cosign, syft and sops read TRIVY_*/COSIGN_*/SYFT_*/SOPS_*
# environment variables as flags. Remove them from every recipe environment.
AMBIENT_TOOL_VARS := $(filter TRIVY_% COSIGN_% SYFT_% SOPS_%,$(.VARIABLES))
unexport $(AMBIENT_TOOL_VARS)
CLEAN_ENV := env $(foreach v,$(AMBIENT_TOOL_VARS),-u $(v))
AMBIENT_SET := $(strip $(foreach v,$(AMBIENT_TOOL_VARS),$(if $(filter environment%,$(origin $(v))),$(v))))

# --- Project variables -------------------------------------------------------
IMAGE_NAME ?= ghcr.io/developmi/caddy-waf-ui
IMAGE      ?=
PLATFORM   ?=
VEX_FILE   ?= vex/$(notdir $(IMAGE_NAME))-vex.json
SARIF_DIR  ?= sarif
SARIF      ?=

# --- Trivy common flags ------------------------------------------------------
VEX_FLAG    = $(if $(wildcard $(VEX_FILE)),--vex $(VEX_FILE))
IGNORE_FLAG = $(if $(wildcard .trivyignore.yaml),--ignorefile .trivyignore.yaml)
GATE_FLAGS  = --severity HIGH,CRITICAL --exit-code 1 --skip-version-check $(IGNORE_FLAG)

# --- Evidence (fail closed) ----------------------------------------------------
EVID_SH = inrepo() { git rev-parse --is-inside-work-tree >/dev/null 2>&1; }; \
  inrepo || { echo "FAIL: not inside a git work tree, or git refuses it (safe.directory?): tracked-file evidence is unavailable" >&2; exit 1; }; \
  files() { [ -n "$$*" ] || { echo "FAIL: empty EVIDENCE list (tools/versions.mk missing or incomplete)" >&2; return 1; }; \
    git ls-files -- "$$@" || { echo "FAIL: git ls-files failed" >&2; return 1; }; }; \
  has() { local o; o=$$(files "$$@") || exit 1; [ -n "$$o" ]; };
HASH_SH = sha_of() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$$1" | awk '{print $$1}'; \
  else shasum -a 256 "$$1" | awk '{print $$1}'; fi; };
SARIF_OUT  = $(if $(SARIF),--format sarif --output $(SARIF_DIR)/$(1).sarif,--format table)

.DEFAULT_GOAL := help

.PHONY: help tools reinstall doctor tools-outdated \
  lint lint-go lint-actions lint-security lint-docker lint-shell lint-yaml lint-ansible \
  fmt fmt-fix vet vuln \
  test test-unit test-race test-coverage test-coverage-gate test-fuzz test-integration test-pkg \
  build docker-build compose-config clean \
  check check-encrypted check-exceptions check-dockerignore release-ready \
  test-security scan-fs scan-config scan-base scan-image

help: ## Show available targets
	@grep -hE '^[a-zA-Z0-9_-]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-18s %s\n", $$1, $$2}'

# --- Setup -------------------------------------------------------------------
tools: ## Install pinned, checksum-verified binaries into tools/bin
	./tools/install.sh

reinstall: ## Force a clean re-download and re-verification of every binary
	REINSTALL=1 ./tools/install.sh

DOCTOR_ALWAYS = trivy|$(TRIVY_VERSION)|--version cosign|$(COSIGN_VERSION)|version,--json \
  syft|$(SYFT_VERSION)|--version rekor-cli|$(REKOR_VERSION)|version,--json vexctl|$(VEXCTL_VERSION)|version,--json \
  jq|$(JQ_VERSION)|--version yq|$(YQ_VERSION)|--version shellcheck|$(SHELLCHECK_VERSION)|--version
DOCTOR_WORKFLOWS = actionlint|$(ACTIONLINT_VERSION)|--version zizmor|$(ZIZMOR_VERSION)|--version
DOCTOR_DOCKER = hadolint|$(HADOLINT_VERSION)|--version
DOCTOR_SOPS   = sops|$(SOPS_VERSION)|--version age|$(AGE_VERSION)|--version
DOCTOR_UV     = uv|$(UV_VERSION)|--version
DOCTOR_TF     = tofu|$(TOFU_VERSION)|version tflint|$(TFLINT_VERSION)|--version
DOCTOR_GO     = golangci-lint|$(GOLANGCI_VERSION)|--version govulncheck|$(GOVULNCHECK_VERSION)|-version
DOCTOR_WAF    = go-ftw|$(GOFTW_VERSION)|--version

doctor: ## Fail on a missing tool, wrong version, symlink, tampered binary, or no git evidence
	@$(if $(AMBIENT_SET),echo "WARN: ambient $(AMBIENT_SET) ignored: tool env vars cannot change gate behaviour",true)
	@uname -sm
	@links=$$(find $(TOOLS) -mindepth 1 -maxdepth 1 -type l 2>/dev/null || true); \
	if [ -n "$$links" ]; then \
	  echo "HIGH: host-dependent symlinks in $(TOOLS) (delete them and run make tools):"; \
	  for l in $$links; do echo "  $$l -> $$(readlink $$l)"; done; exit 1; \
	fi
	@$(EVID_SH) $(HASH_SH) \
	specs="$(DOCTOR_ALWAYS)"; rc=0; \
	has $(EVIDENCE_WORKFLOWS) && specs="$$specs $(DOCTOR_WORKFLOWS)"; \
	has $(EVIDENCE_DOCKERFILE) && specs="$$specs $(DOCTOR_DOCKER)"; \
	has $(EVIDENCE_SOPS) && specs="$$specs $(DOCTOR_SOPS)"; \
	{ has $(EVIDENCE_PY) || has $(EVIDENCE_ANSIBLE); } && specs="$$specs $(DOCTOR_UV)"; \
	has $(EVIDENCE_TF) && specs="$$specs $(DOCTOR_TF)"; \
	has $(EVIDENCE_GO) && { specs="$$specs $(DOCTOR_GO)"; \
	  min="$(GO_MIN_BOOTSTRAP)"; hv=$$(go env GOVERSION 2>/dev/null | sed 's/^go//; s/[^0-9.].*//'); \
	  if [ -z "$$min" ]; then printf '%-12s FAIL: no GO_MIN_BOOTSTRAP in tools/versions.mk\n' go-host; rc=1; \
	  elif [ -z "$$hv" ]; then printf '%-12s FAIL: host go not found (bootstrap >= %s)\n' go-host "$$min"; rc=1; \
	  elif [ "$$(printf '%s\n%s\n' "$$min" "$$hv" | sort -V | head -1)" = "$$min" ]; then \
	    printf '%-12s ok   go %s (bootstrap >= %s)\n' go-host "$$hv" "$$min"; \
	  else printf '%-12s FAIL: host go %s < bootstrap %s\n' go-host "$$hv" "$$min"; rc=1; fi; }; \
	has $(EVIDENCE_WAF) && specs="$$specs $(DOCTOR_WAF)"; \
	for spec in $$specs; do \
	  IFS='|' read -r t want cmd <<<"$$spec"; want=$${want#v}; cmd=$${cmd//,/ }; \
	  if [ -z "$$want" ]; then printf '%-12s FAIL: no pin in tools/versions.mk\n' $$t; rc=1; continue; fi; \
	  if [ ! -x $(TOOLS)/$$t ]; then printf '%-12s FAIL: missing (run make tools)\n' $$t; rc=1; continue; fi; \
	  stamp=$(TOOLS)/.$$t.version; \
	  if [ ! -f "$$stamp" ]; then printf '%-12s FAIL: no stamp %s (run make reinstall)\n' $$t "$$stamp"; rc=1; continue; fi; \
	  sv=$$(sed -n 1p "$$stamp"); \
	  if [ "$${sv#v}" != "$$want" ]; then printf '%-12s FAIL: stamp says %s, pin %s (run make tools)\n' $$t "$$sv" $$want; rc=1; continue; fi; \
	  if ! grep -Eq "^[0-9a-f]{64}[[:space:]]+$$t$$" "$$stamp"; then printf '%-12s FAIL: stamp has no sha256 for the binary (run make reinstall)\n' $$t; rc=1; continue; fi; \
	  hbad=""; \
	  while read -r h b; do \
	    case "$$b" in ""|*/*|.*) hbad="$$hbad bad-stamp-entry"; continue;; esac; \
	    if [ ! -f "$(TOOLS)/$$b" ] || [ -L "$(TOOLS)/$$b" ]; then hbad="$$hbad $$b(missing)"; continue; fi; \
	    [ "$$(sha_of "$(TOOLS)/$$b")" = "$$h" ] || hbad="$$hbad $$b"; \
	  done < <(tail -n +2 "$$stamp"); \
	  if [ -n "$$hbad" ]; then printf '%-12s FAIL: sha256 mismatch against its stamp:%s (tampered or corrupt; run make reinstall)\n' $$t "$$hbad"; rc=1; continue; fi; \
	  trc=0; got=$$($(TOOLS)/$$t $$cmd 2>&1) || trc=$$?; \
	  got=$$(printf '%s\n' "$$got" | sed -n '1,5p' | tr '\n' ' '); \
	  if [ "$$trc" -ne 0 ]; then printf '%-12s FAIL: "%s" exited %s: %s\n' $$t "$$cmd" "$$trc" "$$(printf '%s' "$$got" | cut -c1-80)"; rc=1; continue; fi; \
	  pat=$$(printf '%s' "$$want" | sed 's/\./\\./g'); \
	  if printf '%s' "$$got" | grep -Eq "(^|[^0-9.])$$pat([^0-9]|$$)"; then \
	    printf '%-12s ok   %s (pin %s, sha256 ok)\n' $$t "$$(printf '%s' "$$got" | cut -c1-60)" $$want; \
	  else \
	    printf '%-12s FAIL: pin %s, installed: %s (run make tools)\n' $$t $$want "$$(printf '%s' "$$got" | cut -c1-60)"; rc=1; \
	  fi; \
	done; exit $$rc

tools-outdated: ## Report pins in tools/versions.mk older than the latest upstream release
	@for pair in ACTIONLINT=rhysd/actionlint HADOLINT=hadolint/hadolint TRIVY=aquasecurity/trivy \
	  ZIZMOR=zizmorcore/zizmor COSIGN=sigstore/cosign SYFT=anchore/syft REKOR=sigstore/rekor \
	  VEXCTL=openvex/vexctl JQ=jqlang/jq YQ=mikefarah/yq SHELLCHECK=koalaman/shellcheck \
	  SOPS=getsops/sops AGE=FiloSottile/age UV=astral-sh/uv TOFU=opentofu/opentofu \
	  TFLINT=terraform-linters/tflint GOLANGCI=golangci/golangci-lint GOFTW=coreruleset/go-ftw; do \
	  name=$${pair%%=*}; repo=$${pair#*=}; \
	  pinned=$$(sed -n "s/^$${name}_VERSION[[:space:]]*:=[[:space:]]*v\{0,1\}\([^[:space:]]*\).*/\1/p" tools/versions.mk); \
	  [ -n "$$pinned" ] || continue; \
	  latest=$$(curl -fsSL "https://api.github.com/repos/$$repo/releases/latest" | grep -m1 '"tag_name"' | cut -d'"' -f4 | sed 's/^jq-//; s/^v//'); \
	  if [ "$$pinned" = "$$latest" ]; then printf 'ok        %-10s %s\n' $$name $$pinned; \
	  else printf 'OUTDATED  %-10s pinned %s, latest %s\n' $$name $$pinned "$${latest:-unknown}"; fi; \
	done
	@echo "(govulncheck publishes no GitHub releases; check pkg.go.dev/golang.org/x/vuln manually)"

# --- Lint --------------------------------------------------------------------
lint: fmt vet lint-go lint-actions lint-security lint-docker lint-shell lint-yaml lint-ansible check-encrypted check-dockerignore ## Run all linters

fmt: ## Check Go formatting (gofmt -l)
	@unformatted="$$(gofmt -l .)"; \
	if [ -n "$$unformatted" ]; then \
	  echo "gofmt: the following files are not formatted:"; \
	  echo "$$unformatted"; \
	  exit 1; \
	fi
	@echo "✓ Go formatting passed."

fmt-fix: ## Format all Go files in-place
	@gofmt -w .
	@echo "✓ Go formatting applied."

vet: ## Run go vet static analysis
	@go vet ./...
	@echo "✓ go vet passed."

lint-go: ## Run golangci-lint on all Go packages
	@$(TOOLS)/golangci-lint run ./...
	@echo "✓ Go lint passed."

lint-actions: ## Lint GitHub Actions workflows
	@$(EVID_SH) if ! has $(EVIDENCE_WORKFLOWS); then echo "lint-actions: no tracked workflow, skipped"; exit 0; fi; \
	$(TOOLS)/actionlint

lint-security: ## Audit GitHub Actions workflows with pinned zizmor
	@$(EVID_SH) if has $(EVIDENCE_WORKFLOWS); then $(TOOLS)/zizmor .github/workflows; \
	else echo "lint-security: no tracked workflow, skipped"; fi

lint-shell: ## Lint tracked shell scripts with pinned shellcheck
	@$(EVID_SH) list=$$(files $(EVIDENCE_SHELL)) || exit 1; list=$$(printf '%s\n' "$$list" | sort -u | sed '/^$$/d'); \
	if [ -z "$$list" ]; then echo "lint-shell: no tracked shell script, skipped"; exit 0; fi; \
	printf '%s\n' "$$list" | xargs $(TOOLS)/shellcheck

lint-docker: ## Lint tracked Dockerfiles with pinned hadolint
	@$(EVID_SH) list=$$(files $(EVIDENCE_DOCKERFILE)) || exit 1; \
	if [ -z "$$list" ]; then echo "lint-docker: no tracked Dockerfile, skipped"; exit 0; fi; \
	printf '%s\n' "$$list" | xargs $(TOOLS)/hadolint --failure-threshold warning

lint-yaml: ## Lint tracked YAML with yamllint (uv run --locked)
	@$(EVID_SH) if ! { has $(EVIDENCE_PY) || has $(EVIDENCE_ANSIBLE); }; then echo "lint-yaml: no Python/Ansible evidence, skipped"; exit 0; fi; \
	list=$$(files '*.yml' '*.yaml') || exit 1; \
	if [ -z "$$list" ]; then echo "lint-yaml: no tracked YAML file, skipped"; exit 0; fi; \
	[ -f pyproject.toml ] && [ -f uv.lock ] || { echo "FAIL: yamllint must be a locked dev dependency"; exit 1; }; \
	[ -x $(TOOLS)/uv ] || { echo "FAIL: $(TOOLS)/uv missing (run make tools)"; exit 1; }; \
	printf '%s\n' "$$list" | xargs $(TOOLS)/uv run --locked python -m yamllint --format parsable

lint-ansible: ## Lint Ansible content with ansible-lint (skipped without Ansible evidence)
	@$(EVID_SH) if ! has $(EVIDENCE_ANSIBLE); then echo "lint-ansible: no Ansible evidence, skipped"; exit 0; fi; \
	[ -f pyproject.toml ] && [ -f uv.lock ] || { echo "FAIL: ansible-lint must be a locked dev dependency"; exit 1; }; \
	[ -x $(TOOLS)/uv ] || { echo "FAIL: $(TOOLS)/uv missing (run make tools)"; exit 1; }; \
	$(TOOLS)/uv run --locked python -m ansiblelint

# --- Test & Build ------------------------------------------------------------
vuln: ## Check dependencies for known vulnerabilities (govulncheck)
	@$(TOOLS)/govulncheck ./...
	@echo "✓ Vulnerability scan passed."

test-unit: ## Run unit tests (fast)
	@go test ./...

test-race: ## Run unit tests with race detector
	@go test -race ./...

test-coverage: ## Run tests with race and statement coverage report
	@go test -race -coverprofile=coverage.out ./...
	@go tool cover -func=coverage.out

test-integration: ## Run integration tests with race detector
	@go test -race ./tests/integration/...

test-e2e: ## Run end-to-end tests against a real caddy-waf container (needs Docker)
	@go test -tags e2e -count=1 ./tests/e2e/...

test-pkg: ## Run tests for a specific package: make test-pkg PKG=internal/logs
	@if [ -z "$(PKG)" ]; then echo "Usage: make test-pkg PKG=<package-path>"; exit 1; fi
	@go test -race -cover ./$(PKG)/...

test-fuzz: ## Run fuzz regression tests
	@go test -fuzz=FuzzDomainSlug -fuzztime=2s ./internal/domain/...
	@go test -fuzz=FuzzParseLine -fuzztime=2s ./internal/logs/...

test-coverage-gate: ## Enforce strict statement coverage threshold (>= 85%)
	@go test -race -coverprofile=coverage.out ./...
	@TOTAL_COVER=$$(go tool cover -func=coverage.out | grep '^total:' | awk '{print $$3}' | tr -d '%'); \
	echo "Total statement coverage: $${TOTAL_COVER}% (threshold: 85.0%)"; \
	PASS=$$(awk -v tc="$$TOTAL_COVER" 'BEGIN { print (tc >= 85.0) ? "1" : "0" }'); \
	if [ "$$PASS" != "1" ]; then echo "Coverage $${TOTAL_COVER}% < 85.0%" >&2; exit 1; fi

test: fmt vet vuln test-race test-fuzz test-coverage-gate test-integration build ## Run full test suite (security scans run in build.yml)
	@echo "✓ All tests passed."

build: ## Compile all packages
	@go build ./...

docker-build: ## Build the local Docker image
	@docker build --build-arg VERSION=$$(git describe --tags --always --dirty) -t caddy-waf-ui:local .

compose-config: ## Validate the docker-compose configuration
	@docker compose config --quiet

clean: ## Remove temporary test and coverage artifacts
	@rm -f coverage.out cover.out

# --- Verification gates -------------------------------------------------------
check: lint test ## Pre-push gate: lint, tests and docker context hygiene

release-ready: doctor check test-security ## Pre-release gate: doctor, check and the Trivy layers

define CHECK_DOCKERIGNORE_AWK
function rx(p,   i, c, r, n) {
  r = "^"; n = length(p)
  for (i = 1; i <= n; i++) {
    c = substr(p, i, 1)
    if (c == "*") {
      if (substr(p, i, 2) == "**") {
        if (substr(p, i+2, 1) == "/") { r = r "(.*/)?"; i += 2 } else { r = r ".*"; i += 1 }
      } else r = r "[^/]*"
    } else if (c == "?") r = r "[^/]"
    else if (index("\\.+(){}|^$$", c)) r = r "\\" c
    else r = r c
  }
  return r "$$"
}
function excluded(f,   k, m, parts, np, j, pre, ex) {
  ex = 0
  np = split(f, parts, "/")
  for (k = 1; k <= n; k++) {
    m = 0; pre = ""
    for (j = 1; j <= np; j++) { pre = (j == 1 ? "" : pre "/") parts[j]; if (pre ~ re[k]) { m = 1; break } }
    if (m) ex = !neg[k]
  }
  return ex
}
FILENAME == ARGV[1] {
  sub(/[ \t\r]+$$/, "")
  if ($$0 == "" || $$0 ~ /^#/) next
  n++; neg[n] = 0
  if (substr($$0, 1, 1) == "!") { neg[n] = 1; $$0 = substr($$0, 2) }
  sub(/^\.?\//, "", $$0); sub(/\/+$$/, "", $$0)
  re[n] = rx($$0); next
}
{
  f = $$0; b = f; sub(/.*\//, "", b)
  secret = (b ~ /^\.env/ || b ~ /\.env$$/) && b !~ /\.example$$/
  if (b ~ /\.(pem|key|p12|pfx)$$/ || b ~ /^id_(rsa|ed25519|ecdsa|dsa)/ || b ~ /\.tfstate/ || b == "cosign.key") secret = 1
  if (secret && !excluded(f)) { print "CRITICAL: " f " would enter the docker build context"; bad = 1 }
}
END { exit bad }
endef
export CHECK_DOCKERIGNORE_AWK

check-dockerignore: ## Fail when a secret file at any depth would enter the docker build context
	@$(EVID_SH) if ! has $(EVIDENCE_DOCKERFILE); then echo "check-dockerignore: no tracked Dockerfile, skipped"; exit 0; fi; \
	[ -f .dockerignore ] || { echo "HIGH: Dockerfile tracked but .dockerignore missing"; exit 1; }; \
	git ls-files -co --exclude-standard | awk "$$CHECK_DOCKERIGNORE_AWK" .dockerignore - \
	  && echo "check-dockerignore: no secret file reaches the build context"

check-exceptions: ## Validate .trivyignore.yaml (owner, upstream link, expiry window); reject legacy .trivyignore
	@if [ -f .trivyignore ] && grep -Eqv '^[[:space:]]*(#|$$)' .trivyignore; then \
	  echo "HIGH: legacy .trivyignore has entries; migrate them to .trivyignore.yaml"; exit 1; fi
	@if [ ! -f .trivyignore.yaml ]; then echo "check-exceptions: no .trivyignore.yaml, nothing to check"; exit 0; fi; \
	[ -n "$(TRIVY_EXCEPTION_MAX_DAYS)" ] || { echo "check-exceptions: TRIVY_EXCEPTION_MAX_DAYS missing in tools/versions.mk"; exit 1; }; \
	[ -x $(TOOLS)/yq ] && [ -x $(TOOLS)/jq ] || { echo "check-exceptions: $(TOOLS)/yq or jq missing (run make tools)"; exit 1; }; \
	out=$$($(TOOLS)/yq -o=json '.' .trivyignore.yaml | $(TOOLS)/jq -r --argjson max $(TRIVY_EXCEPTION_MAX_DAYS) '\
	  ((now | strftime("%Y-%m-%d")) + "T00:00:00Z" | fromdate) as $$today \
	  | [ .[]? | arrays | .[] ] | .[] | . as $$e | ($$e.id // "<no id>") as $$id \
	  | ( [ (if ($$e.id | type) != "string" or $$e.id == "" then "missing id" else empty end), \
	        (if ($$e.statement | type) != "string" or ($$e.statement | test("Justification:[[:space:]]*[^[:space:]]"; "i") | not) then "statement lacks Justification: <text>" else empty end), \
	        (if ($$e.statement | type) != "string" or ($$e.statement | test("Owner:[[:space:]]*[^[:space:]]"; "i") | not) then "statement lacks Owner: <name>" else empty end), \
	        (if ($$e.statement | type) != "string" or ($$e.statement | test("https?://[^[:space:]]+") | not) then "statement lacks an upstream link (URL)" else empty end), \
	        (if ((($$e.paths // []) | length) == 0 and (($$e.purls // []) | length) == 0) then "no scope: add paths or purls (a repo-wide exception is not allowed)" else empty end), \
	        (if ($$e.expired_at | tostring | test("^[0-9]{4}-[0-9]{2}-[0-9]{2}$$") | not) then "expired_at missing or not YYYY-MM-DD" \
	         else (($$e.expired_at | tostring) + "T00:00:00Z" | fromdate) as $$x \
	           | (if $$x < $$today then "expired on \($$e.expired_at)" \
	              elif ($$x - $$today) > ($$max * 86400) then "expired_at \($$e.expired_at) is beyond the \($$max)-day window" else empty end) end) \
	      ] | map("FAIL " + $$id + ": " + .) | .[] ), \
	    ( ($$e.statement // "" | tostring | [match("Extended [0-9]{4}-[0-9]{2}-[0-9]{2}:"; "g")] | length) as $$n \
	      | if $$n >= 3 then "HIGH " + $$id + ": extended " + ($$n | tostring) + " times, review the exception" else empty end )'); \
	[ -z "$$out" ] || printf '%s\n' "$$out"; \
	if printf '%s\n' "$$out" | grep -q '^FAIL'; then exit 1; fi; echo "check-exceptions: ok"

check-encrypted: ## Fail when a tracked SOPS or Ansible Vault file is not encrypted
	@$(EVID_SH) rc=0; found=0; \
	files=$$(files $(EVIDENCE_SOPS) | grep -Ev '(^|/)\.sops\.yaml$$' || true); \
	if [ -n "$$files" ]; then found=1; \
	  [ -x $(TOOLS)/sops ] || { echo "check-encrypted: $(TOOLS)/sops missing (run make tools)"; exit 1; }; \
	  while IFS= read -r f; do \
	    if $(CLEAN_ENV) $(TOOLS)/sops filestatus "$$f" 2>/dev/null | grep -Eq '"encrypted":[[:space:]]*true'; then echo "encrypted  $$f"; \
	    else echo "HIGH: $$f is not SOPS encrypted"; rc=1; fi; \
	  done <<<"$$files"; \
	fi; \
	vaults=$$(files $(EVIDENCE_VAULT)) || exit 1; \
	if [ -n "$$vaults" ]; then found=1; \
	  while IFS= read -r f; do \
	    if [ "$$(head -c 15 "$$f")" = '$$ANSIBLE_VAULT;' ]; then echo "encrypted  $$f"; \
	    else echo "HIGH: $$f is not Ansible Vault encrypted (missing \$$ANSIBLE_VAULT; header)"; rc=1; fi; \
	  done <<<"$$vaults"; \
	fi; \
	[ $$found = 1 ] || echo "check-encrypted: no encrypted files tracked, skipped"; exit $$rc

# --- Security: four Trivy layers ---------------------------------------------
test-security: check-exceptions scan-fs scan-config ## Exceptions check + Trivy layers (scan-base with container evidence, scan-image with a Dockerfile)
	@$(EVID_SH) \
	if has $(EVIDENCE_DOCKERFILE) $(EVIDENCE_COMPOSE); then $(MAKE) --no-print-directory scan-base; fi; \
	if has $(EVIDENCE_DOCKERFILE); then $(MAKE) --no-print-directory scan-image; fi

scan-fs: ## Layer 1: repo filesystem (lockfile CVEs, secrets)
	@mkdir -p $(SARIF_DIR)
	$(CLEAN_ENV) $(TOOLS)/trivy fs --scanners vuln,secret $(GATE_FLAGS) $(VEX_FLAG) $(call SARIF_OUT,scan-fs) .

scan-config: ## Layer 2: Dockerfile, compose and IaC configuration
	@mkdir -p $(SARIF_DIR)
	$(CLEAN_ENV) $(TOOLS)/trivy config $(GATE_FLAGS) $(call SARIF_OUT,scan-config) .

define BASE_IMAGES_AWK
FNR == 1 { delete args; delete stage; from_seen = 0 }
/^[[:space:]]*ARG[[:space:]]/ && !from_seen { split($$2, kv, "="); if (kv[2] != "") args[kv[1]] = kv[2]; next }
/^[[:space:]]*FROM[[:space:]]/ {
  from_seen = 1; i = 2
  while ($$i ~ /^--/) i++
  ref = $$i; alias = ""
  if (toupper($$(i+1)) == "AS") alias = tolower($$(i+2))
  while (match(ref, /\$$\{?[A-Za-z_][A-Za-z0-9_]*\}?/)) {
    name = substr(ref, RSTART, RLENGTH); gsub(/[$${}]/, "", name)
    if (!(name in args)) { print "unresolved ARG " name " in " FILENAME > "/dev/stderr"; bad = 1; exit }
    ref = substr(ref, 1, RSTART-1) args[name] substr(ref, RSTART+RLENGTH)
  }
  if (!(tolower(ref) in stage) && tolower(ref) != "scratch") print ref
  if (alias != "") stage[alias] = 1
}
END { exit bad }
endef
export BASE_IMAGES_AWK

scan-base: ## Layer 3: external images in every Dockerfile FROM (builders included) and compose image: keys
	@$(EVID_SH) mkdir -p $(SARIF_DIR); \
	dfs=$$(files $(EVIDENCE_DOCKERFILE)) || exit 1; cfs=$$(files $(EVIDENCE_COMPOSE)) || exit 1; \
	if [ -z "$$dfs$$cfs" ]; then echo "scan-base: no container evidence, skipped"; exit 0; fi; \
	{ [ -z "$$cfs" ] || [ -x $(TOOLS)/yq ]; } || { echo "FAIL: $(TOOLS)/yq missing (run make tools)"; exit 1; }; \
	refs=$$( { \
	  if [ -n "$$dfs" ]; then printf '%s\n' "$$dfs" | xargs awk "$$BASE_IMAGES_AWK" || exit 1; fi; \
	  if [ -n "$$cfs" ]; then \
	    while IFS= read -r f; do \
	      $(TOOLS)/yq '.services[] | select(has("image") and (has("build") | not)) | .image' "$$f" | while IFS= read -r r; do \
	        r=$$(printf '%s' "$$r" | sed -E 's/\$$\{[A-Za-z_][A-Za-z0-9_]*:?-([^}]*)\}/\1/g'); \
	        case "$$r" in *'$$'*) echo "unresolved variable in compose image '$$r' ($$f)" >&2; exit 1;; esac; \
	        printf '%s\n' "$$r"; \
	      done || exit 1; \
	    done <<<"$$cfs" || exit 1; \
	  fi; } | sort -u ); \
	rc=0; \
	for ref in $$refs; do \
	  out=$$(printf '%s' "$$ref" | tr -c 'A-Za-z0-9._-' '_'); \
	  echo "== scan-base: $$ref"; \
	  $(CLEAN_ENV) $(TOOLS)/trivy image --image-src remote --scanners vuln $(GATE_FLAGS) $(VEX_FLAG) $(if $(SARIF),--format sarif --output $(SARIF_DIR)/scan-base-$$out.sarif,--format table) "$$ref" || rc=1; \
	done; exit $$rc

scan-image: ## Layer 4: the final built image, IMAGE= required (set PLATFORM for one arch)
	@[ -n "$(IMAGE)" ] || { echo "FAIL: scan-image needs IMAGE=<registry>/<name>@<digest> (or a local tag); there is no default"; exit 1; }
	@mkdir -p $(SARIF_DIR)
	$(CLEAN_ENV) $(TOOLS)/trivy image --scanners vuln,secret $(GATE_FLAGS) $(VEX_FLAG) \
	  $(if $(PLATFORM),--platform $(PLATFORM)) \
	  $(call SARIF_OUT,scan-image$(if $(PLATFORM),-$(subst /,-,$(PLATFORM)))) $(IMAGE)
