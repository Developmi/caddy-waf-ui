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
SHELLCHECK_VERSION := 0.11.0
SHELLCHECK_SHA256_LINUX_AMD64 := b7af85e41cc99489dcc21d66c6d5f3685138f06d34651e6d34b42ec6d54fe6f6
SHELLCHECK_SHA256_LINUX_ARM64 := 68a8133197a50beb8803f8d42f9908d1af1c5540d4bb05fdfca8c1fa47decefc
SHELLCHECK_SHA256_DARWIN_AMD64 := c2c15e08df0e8fbc374c335b230a7ee958c313fa5714817a59aa59f1aa594f51
SHELLCHECK_SHA256_DARWIN_ARM64 := 339b930feb1ea764467013cc1f72d09cd6b869ebf1013296ba9055ab2ffbd26f

# integrity: checksums.sha256 (official checksum file, v2.15.1)
HADOLINT_VERSION := 2.15.1
HADOLINT_SHA256_LINUX_AMD64 := c7187db94eeeeca956519a6af171adc31453941a1e777961f6e680f697c8c507
HADOLINT_SHA256_LINUX_ARM64 := f6198ef8090f404dbb771abfee086eb8c48ac177f30da7fd3510aca35b344b5d
HADOLINT_SHA256_DARWIN_AMD64 := ffe9bb18b23d5ed1eae50237aecdbb523d016e96da0bd4e7aa432040acfc3fde
HADOLINT_SHA256_DARWIN_ARM64 := 5c09f3213f8e40406abe048233d985eebef336d4a6a20021be47fadb6cf480a2

# ------------------------------------------------------------------------------
# 3. VULNERABILITY, SECRET & CVE SCANNER
# ------------------------------------------------------------------------------
# integrity: trivy_0.76.2_checksums.txt (official checksum file, v0.76.2)
TRIVY_VERSION := 0.76.2
TRIVY_SHA256_LINUX_AMD64 := bc0fc726e017b8927a62b2d3531d7a84ee01769daf5c99ed866dced54089fdbf
TRIVY_SHA256_LINUX_ARM64 := ab9d51f86e6a5fb936f605faff6b593ac51bc378fff4d3e8b9d58358b9c367c3
TRIVY_SHA256_DARWIN_AMD64 := e08bb9ea449ecf66c6bfb03cbb8697c503ff33d35fc585c9747e3eaeb7ed4c7b
TRIVY_SHA256_DARWIN_ARM64 := ae7ea358326960406b703c77b2ac490190797d80b306b5b50c2a27221da0a5b8

# ------------------------------------------------------------------------------
# 4. SUPPLY CHAIN & CRYPTOGRAPHIC ARTIFACTS (UNIVERSAL)
# ------------------------------------------------------------------------------
# integrity: cosign_checksums.txt (official checksum file, v3.1.6)
COSIGN_VERSION := 3.1.6
COSIGN_SHA256_LINUX_AMD64 := 318a99ade4156a0c4113aa983b46c0a0830fa7896a096c63121ee47b610a94c6
COSIGN_SHA256_LINUX_ARM64 := bbb2ebc765f483cf9fac42da8763dddc2b55b350ee12ea0c44a520a6d6d52334
COSIGN_SHA256_DARWIN_AMD64 := a91eebd5824c1d40a2f3fb730a65f470ec0acf99e5c63dc7b79c322eeb9b5549
COSIGN_SHA256_DARWIN_ARM64 := 0ce6045c42e9f21427b3a8b70d54b130ca35cdd88a38358cc303fc6fec7366ba

# integrity: syft_1.57.2_checksums.txt (official checksum file, v1.57.2)
SYFT_VERSION := 1.57.2
SYFT_SHA256_LINUX_AMD64 := ad92bd3ec1b94a3df01d4d0aec199afa9c42b72e86da436ff5f837914d32706b
SYFT_SHA256_LINUX_ARM64 := 8efe605309c98798e1ee0cffdcf8c05ca26819b4cd44c0b03650f1e963e9bdb6
SYFT_SHA256_DARWIN_AMD64 := 73c6100bc43fbcc1c99aed3428d859c6289c4076be7e296dde7e427324c15908
SYFT_SHA256_DARWIN_ARM64 := 38afbcc03a9d9afac2d7572432fd2c435e051e03930582ea90f4710ffb515224

# integrity: rekor_checksums.txt (official checksum file, v1.6.5)
REKOR_VERSION := 1.6.5
REKOR_SHA256_LINUX_AMD64 := 86316c9b0c8616ff3b1791772e88c640c84129346c0596143bf696845525fb71
REKOR_SHA256_LINUX_ARM64 := dd6b9c3918ddc5b4c74ef180dc42db54551b3ada31e13719cd50247b95709ce1
REKOR_SHA256_DARWIN_AMD64 := b76090a3a713e6c423f5ca3a8847ccfc9605b68234dcd70ef316f117e826996a
REKOR_SHA256_DARWIN_ARM64 := 71a3633db7605183fa63f1dda20017b63efdaa1aabe14d02820eebb3cd3ca5d8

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

# integrity: checksums (official checksum file, v4.54.3)
YQ_VERSION := 4.54.3
YQ_SHA256_LINUX_AMD64 := 129534601871538efe0ba4c5e62a34fb1d5f469bcb975c4fddeb467d82974973
YQ_SHA256_LINUX_ARM64 := 89f69310b61b68d1245065a1241d1fc843f7a36cd6103ffd77ad987613bd1b67
YQ_SHA256_DARWIN_AMD64 := 96d5105ffd693d6845c54fbd825b2d1bbdb8619e0a2ce6af95e5654e841e0984
YQ_SHA256_DARWIN_ARM64 := a2aebb93b5bdcb61bb76f630e42a0ef6a3ee10842a6516cd7b9e4080786ec593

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
# integrity: sha256.sum (official checksum file, v0.13.10)
UV_VERSION := 0.13.10
UV_SHA256_LINUX_AMD64 := bf65ac1a0af10f92c522d91ac096c7c0a39657647b155577e7836c2cbbb4526c
UV_SHA256_LINUX_ARM64 := 14590f644805a6234ffe071154340669e38137f38e60aa9629690119704107d2
UV_SHA256_DARWIN_AMD64 := 153e03197588204c04fc4c81cc4bafbfa4280222a385e4ee36a87aeec0ae63b4
UV_SHA256_DARWIN_ARM64 := e419bf07533bdbf48795fc793601c834dd79db57a8c49ce8e25cfe3a8639958d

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
# integrity: golangci-lint-2.15.0-checksums.txt (official checksum file, v2.15.0)
GOLANGCI_VERSION := 2.15.0
GOLANGCI_SHA256_LINUX_AMD64 := 9b7fe6a6bf6334b98decf8d86b11415ea7889afdabdd1959fdce23af2a9ebcea
GOLANGCI_SHA256_LINUX_ARM64 := b4d8f17068b35ee6060cc2f69a16fb48740d706fbba81661c318649c114a6998
GOLANGCI_SHA256_DARWIN_AMD64 := 767b899a28285e88ded2823d5dcc4bc5ef681173eb2d80f029a7b17ee4ece3b8
GOLANGCI_SHA256_DARWIN_ARM64 := d1e409481a8ca846c4bc97e781eb5cb1bd5c23353a0b3977a1cbda1b1b6447d5
# integrity: Go checksum database (go install verifies the module; no SHA here)
GOVULNCHECK_VERSION := v1.10.0

# ------------------------------------------------------------------------------
# 10. WAF INTEGRATION ENGINE (CONDITIONAL: EVIDENCE_WAF)
# ------------------------------------------------------------------------------
# integrity: ftw-checksums.txt (official checksum file, v2.7.0)
GOFTW_VERSION := 2.7.0
GOFTW_SHA256_LINUX_AMD64 := c2dfdbe87b3aa6d939a8718c7630deeee6b437b442acd82b4b5b2421fdaacbe8
GOFTW_SHA256_LINUX_ARM64 := 76fa1f672174194664434d6302a17eed0d5c10a646265415a988ef21d84a5405
GOFTW_SHA256_DARWIN_AMD64 := 2278942c929b0e08ae39842314ff2c3cb340e0c8c3803b8ba199293529513a19
GOFTW_SHA256_DARWIN_ARM64 := 49ed6c10780d4b0fdee01f72e208b87d199f4953538b01e7449cb97109bb3f05
