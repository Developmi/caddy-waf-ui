# ==============================================================================
# Master Pinned Tool Versions (Developmi / Miguel-DevOps Standard)
# Zero Ambient Dependency: all binaries are verified with immutable SHA-256 digests.
# tools/install.sh reads versions and checksums ONLY from this file; exported
# environment variables with the same names are ignored.
# Checksums come from each project's official checksum file for the exact
# version. Blocks marked "GitHub asset digest" are the weaker fallback for
# projects that publish no checksum file.
# ==============================================================================

# Host go is only a bootstrap (for `go install` of govulncheck). The exact Go
# version comes from the `toolchain` directive in go.mod. govulncheck is built
# with GOTOOLCHAIN=local, so this minimum must match the `go` line of
# golang.org/x/vuln at GOVULNCHECK_VERSION (v1.10.0 declares go 1.26.0).
# Bump both together.
GO_MIN_BOOTSTRAP := 1.26

# Per-project window (days) for accepted-risk exceptions in .trivyignore.yaml.
# Projects may raise it deliberately; see the contract for the extension rule.
TRIVY_EXCEPTION_MAX_DAYS := 30

# ------------------------------------------------------------------------------
# EVIDENCE: the ONE list of `git ls-files` pathspecs that activates each tool
# group. The installer (tools/install.sh) and every Makefile condition (doctor,
# lint-*, scan-*, check-*) read these variables; nothing else defines evidence.
# Rules: values are space-separated pathspecs, quoted with single quotes, no
# trailing comment on the line (the installer parses them without eval). `*`
# crosses `/`, so a root file needs its own entry next to its `*/` twin.
# An empty or missing list fails closed (never read as "no evidence").
# ------------------------------------------------------------------------------
EVIDENCE_WORKFLOWS := '.github/workflows/*'
EVIDENCE_DOCKERFILE := 'Dockerfile' '*/Dockerfile' 'Dockerfile.*' '*/Dockerfile.*' '*.Dockerfile' '*.dockerfile' 'Containerfile' '*/Containerfile' 'Containerfile.*' '*/Containerfile.*'
EVIDENCE_COMPOSE := 'compose*.y*ml' '*/compose*.y*ml' 'docker-compose*.y*ml' '*/docker-compose*.y*ml'
EVIDENCE_SOPS := '*.sops.*' '*.enc.*'
EVIDENCE_VAULT := 'vault.yml' '*/vault.yml' 'vault.yaml' '*/vault.yaml' '*.vault'
EVIDENCE_PY := 'pyproject.toml' '*/pyproject.toml' 'uv.lock' '*/uv.lock'
EVIDENCE_ANSIBLE := 'ansible.cfg' '*/ansible.cfg' 'galaxy.yml' '*/galaxy.yml'
EVIDENCE_TF := '*.tf'
EVIDENCE_GO := 'go.mod' '*/go.mod'
EVIDENCE_WAF := 'Caddyfile' '*/Caddyfile' 'Caddyfile.*' '*/Caddyfile.*' '*coraza*.conf' '*coraza*.json' '.ftw.yaml' '*/.ftw.yaml' 'ftw.yml' '*/ftw.yml' 'tests/integration/crs/*'
EVIDENCE_NODE := 'package.json' '*/package.json'
EVIDENCE_SHELL := '*.sh' 'tools/install.sh'

# ------------------------------------------------------------------------------
# 1. CI/CD & WORKFLOW LINTERS (CONDITIONAL: EVIDENCE_WORKFLOWS)
# ------------------------------------------------------------------------------
# integrity: actionlint_1.7.12_checksums.txt (official checksum file, v1.7.12)
ACTIONLINT_VERSION := 1.7.12
ACTIONLINT_SHA256_LINUX_AMD64 := 8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8
ACTIONLINT_SHA256_LINUX_ARM64 := 325e971b6ba9bfa504672e29be93c24981eeb1c07576d730e9f7c8805afff0c6
ACTIONLINT_SHA256_DARWIN_AMD64 := 5b44c3bc2255115c9b69e30efc0fecdf498fdb63c5d58e17084fd5f16324c644
ACTIONLINT_SHA256_DARWIN_ARM64 := aba9ced2dee8d27fecca3dc7feb1a7f9a52caefa1eb46f3271ea66b6e0e6953f

# integrity: GitHub asset digest (no upstream checksum file)
ZIZMOR_VERSION := 1.33.1
ZIZMOR_SHA256_LINUX_AMD64 := 3e6a301c7a820a2501915f5a9de8c0486da82bdec7965f068477538a98743d43
ZIZMOR_SHA256_LINUX_ARM64 := aa487c792a7cbbe86e4f8dccd3b66de33b3b51813c090aaa0842d7ea08a3fc35
ZIZMOR_SHA256_DARWIN_AMD64 := 8b609d38243c6dd6ddd29bf93d02d886eb507383fe4735b1cde73e66e4de4f29
ZIZMOR_SHA256_DARWIN_ARM64 := 68516d45723aac36e9c87c47d56e8418009fcb919c6ceb44514d85b9d0c1c011

# ------------------------------------------------------------------------------
# 2. SHELL & DOCKERFILE LINTERS (hadolint: EVIDENCE_DOCKERFILE)
# ------------------------------------------------------------------------------
# integrity: GitHub asset digest (no upstream checksum file)
SHELLCHECK_VERSION := 0.12.0
SHELLCHECK_SHA256_LINUX_AMD64 := 11b3672390576d2dc9d7172d52d51a90f917100b07e0f840a1a96bcc6bc9294e
SHELLCHECK_SHA256_LINUX_ARM64 := 67c620344c90f87fe229844d537bc45499c9e6bb93efeb136d0ccf05b6f51aed
SHELLCHECK_SHA256_DARWIN_AMD64 := 5d7d970bb3b1f4bbc085bb832931732628969873df9e13678cd0204ab540fc65
SHELLCHECK_SHA256_DARWIN_ARM64 := c014f7e5f766d68c9ce6f2cd322f8c2b7e531dc7ad7f008b30ec76b6d606a307

# integrity: checksums.sha256 (official checksum file, v2.17.0)
HADOLINT_VERSION := 2.17.0
HADOLINT_SHA256_LINUX_AMD64 := f6b18723466c74b16396a3d9a7018a7822592978a7246ddb6f4e2de1357706b3
HADOLINT_SHA256_LINUX_ARM64 := 10253e832d05a2a0abeae267260d2b046517b7e6249340f55672b6eb300f6ecf
HADOLINT_SHA256_DARWIN_AMD64 := e72f0589bdc81a19cc83e4f5ca2f8c74be812fc6c158aacc04a3b56cfe944dc4
HADOLINT_SHA256_DARWIN_ARM64 := bb33421eb8104943f62039656aeb8396a2fbc129a3f83f658217c54ca10c04f2

# ------------------------------------------------------------------------------
# 3. VULNERABILITY, SECRET & CVE SCANNER
# ------------------------------------------------------------------------------
# integrity: trivy_0.77.0_checksums.txt (official checksum file, v0.77.0)
TRIVY_VERSION := 0.77.0
TRIVY_SHA256_LINUX_AMD64 := c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6
TRIVY_SHA256_LINUX_ARM64 := fd74c0251b136a68532f1cdbe38c3a52c2da1b4f11b0b81f643babfbc36ca595
TRIVY_SHA256_DARWIN_AMD64 := 80418b41b3371b2013a28d438f6051e0d430ba6619a71efb4bcb423b367fdfd7
TRIVY_SHA256_DARWIN_ARM64 := 83a0ed9b360e31c07b9bdfed3dadea01136f83fbe3b7f6f57112b2aa033783c5

# ------------------------------------------------------------------------------
# 4. SUPPLY CHAIN & CRYPTOGRAPHIC ARTIFACTS (UNIVERSAL)
# ------------------------------------------------------------------------------
# integrity: cosign_checksums.txt (official checksum file, v3.1.7)
COSIGN_VERSION := 3.1.7
COSIGN_SHA256_LINUX_AMD64 := 51c91de4d1a42872db0067b48518175e8cb08f6c1d53c21bdc8cb1c552f53afe
COSIGN_SHA256_LINUX_ARM64 := c84ae4e7cf6e53144927a255cc74f160d737d916332d2e78eec681ec33b90977
COSIGN_SHA256_DARWIN_AMD64 := 95e7b4de8ede9874d7e3550e80ba792341490fa6ad33b8dd704dec9fa86943b6
COSIGN_SHA256_DARWIN_ARM64 := b631fe3891235e5359c0564b789b958862b36cb16ef476954caac7e57c150522

# integrity: syft_1.58.0_checksums.txt (official checksum file, v1.58.0)
SYFT_VERSION := 1.58.0
SYFT_SHA256_LINUX_AMD64 := 8bf6b1b9f1cd0b9eaca595f8f4b45f5d2815850a5b0f78d31fac0023772d24e8
SYFT_SHA256_LINUX_ARM64 := 3d9c44f7ce58599d3bd81461dfec1db79d0df5590485376831b079896448b1e2
SYFT_SHA256_DARWIN_AMD64 := 2c9a9b71cc4437e3cf32a4f1ff05867cb4afc8a8f7fa93ee1dc4dcd6de632cc4
SYFT_SHA256_DARWIN_ARM64 := 24818be31c9473ad791e80802412e0942da8a2747facb53432b0c3053a699053

# integrity: rekor_checksums.txt (official checksum file, v1.6.6)
REKOR_VERSION := 1.6.6
REKOR_SHA256_LINUX_AMD64 := 7a409a023435e57a8e6e1817f237e14f2beb856d3eb25338d251481f5eaaafc2
REKOR_SHA256_LINUX_ARM64 := d3265c9a13e49961509a32e416a1e220d025dbcaed763046c0907ebf6ad3f00c
REKOR_SHA256_DARWIN_AMD64 := bca32860d311440e1d2355958b81330f0098b5465b5e634aa6a02ae81d32badf
REKOR_SHA256_DARWIN_ARM64 := f4511c7ba899f206d5ab857c13602fac1c5eccba8927d550b9fd425582776fc2

# integrity: vexctl_checksums.txt (official checksum file, v0.4.4)
VEXCTL_VERSION := 0.4.4
VEXCTL_SHA256_LINUX_AMD64 := d315e2778af88b999ad4bba30a08aa2677ed701638e16c341b6d57b43c1e064d
VEXCTL_SHA256_LINUX_ARM64 := 2f37f2d6fd00d3d73dc2c657639d2f3b00060608aef517766fdd0e0dc07abe21
VEXCTL_SHA256_DARWIN_AMD64 := 6e9631e7b5020b9e5f42d57fb6670dd5323156d8d68a608aab9a8ebea0544702
VEXCTL_SHA256_DARWIN_ARM64 := 6d810a5022d7624a7cfe71dbdb973708d4fe4e8210d8f7bd99266f6e282b04f7

# ------------------------------------------------------------------------------
# 5. DATA FORMAT TOOLS (UNIVERSAL). jq for JSON exclusively; yq for YAML, TOML and the rest
# ------------------------------------------------------------------------------
# integrity: sha256sum.txt (official checksum file, v1.8.2)
JQ_VERSION := 1.8.2
JQ_SHA256_LINUX_AMD64 := b1c22172dd303f3be49e935aa56aa48a8b7a46e0bc838b4997d3bb451495870f
JQ_SHA256_LINUX_ARM64 := 8b85c817833814ddca00a144c33705546355afccf0cf39b188f3cdb48b852309
JQ_SHA256_DARWIN_AMD64 := e94b266e3c26690550006abe63152b782280f4e14374accdf04cbde844f00bc0
JQ_SHA256_DARWIN_ARM64 := 2d75340ba57a4b4b4c8708a21c2dc8e958a48aaa8bba13b27f77f6e4c0eca07e

# integrity: checksums (official checksum file, v4.55.1)
YQ_VERSION := 4.55.1
YQ_SHA256_LINUX_AMD64 := 6e92be74575f4a03255b0aff9f7fcba37071a26c955387d4f62ca21ed4e190e9
YQ_SHA256_LINUX_ARM64 := 69d0349df0e6b6bcedc7261d4672c09169505fbbbce277e4a20dcec8ee7580e9
YQ_SHA256_DARWIN_AMD64 := 112156510d0b78a31ed1a6dc7277bf6c7e7b8914a5792e6df3864614e2947a4d
YQ_SHA256_DARWIN_ARM64 := 62907c8dd0e5b1679716271c7f9b1e21f09678f0a2d3b02cbad27d86b3189c13

# ------------------------------------------------------------------------------
# 6. SECRETS ENCRYPTION (CONDITIONAL: EVIDENCE_SOPS)
# ------------------------------------------------------------------------------
# integrity: sops-v3.13.3.checksums.txt (official checksum file, v3.13.3)
SOPS_VERSION := 3.13.3
SOPS_SHA256_LINUX_AMD64 := e5bec3346a873ae91d871550f3e698c1aad962aff462a080e40f25fde17fef6b
SOPS_SHA256_LINUX_ARM64 := 53b0abacd38ef1b12a66d6c100956691b9cefce018d91f81e73ddf7438b94d77
SOPS_SHA256_DARWIN_AMD64 := 42162d5cef10b74fcf80a045a70e658d7ce6e63d6ea1be6f347e44015714468d
SOPS_SHA256_DARWIN_ARM64 := b97c0d434aab577dc40310e8d22ff9e45eef4c80638ab978daae9b4681c59286

# integrity: GitHub asset digest (no upstream checksum file)
AGE_VERSION := 1.3.2
AGE_SHA256_LINUX_AMD64 := cbe24006683f8eb669266162894b9a522a1af52f2665fbc63a4bb032ed26ac10
AGE_SHA256_LINUX_ARM64 := 6b8dc4333c53a5a57c9e5834e3a48f92605d7154014cd07269ff3327db5d37f4
AGE_SHA256_DARWIN_AMD64 := 1d1e4bc66e1427edad7739ae7616157de0e79db8b6d2a1497d7d9925fb06a539
AGE_SHA256_DARWIN_ARM64 := e2020b073c44f692685a24d6abc378817eb81ffaaf49fd0531ef8565f767f2f5

# ------------------------------------------------------------------------------
# 7. PYTHON (CONDITIONAL: EVIDENCE_PY or EVIDENCE_ANSIBLE)
# ------------------------------------------------------------------------------
# integrity: per-asset .sha256 (official checksum file, v0.14.0)
UV_VERSION := 0.14.0
UV_SHA256_LINUX_AMD64 := 5ef099434875a9c9178db4c6d058b829f9b0619aaf9258ee38dec848acc216b9
UV_SHA256_LINUX_ARM64 := 8c02faed8eca1fba99194a9ee56c4795ff78d894bb28559cc2898257d7a88fef
UV_SHA256_DARWIN_AMD64 := 07fdb9ee2c47f75a690aa112499a47795d16f4d4c6003e1fb039d129a7f75f45
UV_SHA256_DARWIN_ARM64 := 9f29a3f22aff771cb5695eb5e3f77e359177e6d09ea0278b0aa3928ec6b63fb1

# ------------------------------------------------------------------------------
# 8. IAC (CONDITIONAL: EVIDENCE_TF)
# ------------------------------------------------------------------------------
# integrity: tofu_1.13.10_SHA256SUMS (official checksum file, v1.13.10)
TOFU_VERSION := 1.13.10
TOFU_SHA256_LINUX_AMD64 := f606b6117ee03177374806d56d580bde7b512aff69f86d2b9f3148dced4ca375
TOFU_SHA256_LINUX_ARM64 := 9dcdabf93c5209feaa35a7bb6d41f4d71b0880c4c4dfaf275d612f5b6facc28a
TOFU_SHA256_DARWIN_AMD64 := 996b3a4ea0c531e4bfc6cf7d4a819417ac119b88646dbf2a855ca8e2518b575f
TOFU_SHA256_DARWIN_ARM64 := 72d39c8492f04bb0fb1642615ad29fdfe35e6a344bd2ad425c5bc8559e7e2b61

# integrity: checksums.txt (official checksum file, v0.66.0)
TFLINT_VERSION := 0.66.0
TFLINT_SHA256_LINUX_AMD64 := 22be11cadc25cd02401e94c0ccc91aa63467debb8485c2a755d98f4c0a9d1e2e
TFLINT_SHA256_LINUX_ARM64 := 1105a0a5ddee7cdac7957a3475571a946b839192ea1bc0c722c6c4686001067e
TFLINT_SHA256_DARWIN_AMD64 := e2d98b60adb2602a252ee9efb036e237edf13c8fda91f4d513d3357e1a01a889
TFLINT_SHA256_DARWIN_ARM64 := 859b26af07ead7e65cee7eec9d050b2e2571dc28395b7a39191cae088cd67803

# ------------------------------------------------------------------------------
# 9. GO (CONDITIONAL: EVIDENCE_GO). Go itself comes from the go.mod `toolchain` directive
# ------------------------------------------------------------------------------
# integrity: golangci-lint-2.16.0-checksums.txt (official checksum file, v2.16.0)
GOLANGCI_VERSION := 2.16.0
GOLANGCI_SHA256_LINUX_AMD64 := 9bb2f6f4a1d527a30f4dbf185efcb6435e86578f3bef62eb0a476467ca15e758
GOLANGCI_SHA256_LINUX_ARM64 := 528fd13315d32c624407cbd1f8e0193cbb469c3911ff5c998fbc5a40091e1066
GOLANGCI_SHA256_DARWIN_AMD64 := 7710ab59de86192b35ec8426689c2f872a76ee4bd9bb32d1b5250a46bcdbe073
GOLANGCI_SHA256_DARWIN_ARM64 := 8f3104e0d219eab74e020263cc3b7a19f5b8868bbf4778ccce2eaaa86bfe5bcf
# integrity: Go checksum database (go install verifies the module; no SHA here)
GOVULNCHECK_VERSION := v1.10.0

# ------------------------------------------------------------------------------
# 10. WAF INTEGRATION ENGINE (CONDITIONAL: EVIDENCE_WAF)
# ------------------------------------------------------------------------------
# integrity: ftw-checksums.txt (official checksum file, v2.8.0)
GOFTW_VERSION := 2.8.0
GOFTW_SHA256_LINUX_AMD64 := 05c764379ffe0d3ea9319b7123534720c101ced282696dfa1e385aedbe8782bd
GOFTW_SHA256_LINUX_ARM64 := fea428376691d8d7cbf3fd7facf2b976be2387b9bd7ab528ef13c5166b9c61c2
GOFTW_SHA256_DARWIN_AMD64 := 80dbd40eec6b38b5168b7bd37c2fe2aa5f355efdca69ba2b1eaf6cc2136a948c
GOFTW_SHA256_DARWIN_ARM64 := 575573e1d377f6e3a829231a1d9dd3b1700f837c89e7eb6176b10902cf640023
