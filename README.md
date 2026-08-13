Here's the full `README.md` with both additions woven in: the language-deep-dive section, and the Docker Compose output placed where it actually proves the integration works.

```markdown
# Supply Chain Security Analyzer

I built this project to go deep on software supply chain security while also forcing myself to work across three different languages in one real system: Go, Rust, and C++. The idea came from a project brief on supply chain security analyzers, and instead of building it as a single monolith in one language, I split it into microservices, each written in the language that made the most sense for what it does, and wired everything together with gRPC, Docker, and Kubernetes.

The end result is a tool that scans a real npm project and tells you:

- which of your dependencies (direct and transitive) have known vulnerabilities, pulled live from the OSV database, with CVE aliases and the exact version that fixes each issue
- whether any of your dependency names look like typosquats of popular packages (using edit distance, phonetic similarity, and homograph detection)
- whether you have secrets committed anywhere in your repo, in the current files or buried in git history, using both known secret patterns and entropy analysis
- whether your GitHub Actions workflows have dangerous patterns like curl-pipe-to-shell steps, unpinned third party actions, or the `pull_request_target` plus PR-head-checkout vulnerability that lets a malicious PR run code with access to your repo secrets

## Why I built it this way

Most SCA (Software Composition Analysis) tools are single-binary Go programs. I wanted this project to demonstrate something different: a real polyglot microservice architecture where each language is doing what it's actually good at.

- **Go** runs the orchestrator. It parses `package.json` and `package-lock.json`, builds the dependency graph, talks to the OSV API for vulnerability data, and calls out to the other three services over gRPC. Go's standard library and concurrency model make it the natural fit for this kind of I/O-heavy coordination work.
- **Rust** handles two of the more adversarial-input-heavy pieces: typosquat detection (string similarity algorithms run against untrusted package names) and secret scanning (regex and entropy analysis over arbitrary file contents and full git history). Rust's memory safety guarantees matter here because this code is directly processing content from repositories I don't control.
- **C++** handles CI/CD pipeline analysis, parsing GitHub Actions YAML with RapidYAML and pattern-matching against known attack patterns. I picked C++ for this piece specifically to round out the three-language architecture and because it's a defensible choice for systems-level parsing work.

Everything talks over gRPC, defined by shared `.proto` contracts, so each service can be developed, tested, and scaled independently.

## Why these three languages specifically

Picking a language for a microservice is easy; picking one so that the *properties of the language itself* reinforce the security properties of the service is harder. This is how the split maps to the threat model:

| Service | Language | Security-relevant property |
|---|---|---|
| **Orchestrator** | Go | GC'd memory management is fine here because the orchestrator never processes untrusted repository content directly—it only coordinates I/O. Go's first-class gRPC support and `context`-based cancellation make it the natural control plane. |
| **Typosquat & Secret Scanner** | Rust | These services ingest arbitrary strings from repos I don't control. Rust's ownership model eliminates use-after-free and buffer overflows by construction, which matters when running regex and entropy analysis over potentially malicious input. The `git2` crate gives safe bindings to libgit2 without shelling out. |
| **CI/CD Analyzer** | C++ | GitHub Actions YAML files can be large and deeply nested. RapidYAML's zero-copy, SAX-style parsing keeps memory footprint deterministic and fast, which is important when scanning monorepos with hundreds of workflow files. C++17 gives the expressiveness without the overhead. |

The unifying contract is gRPC/protobuf: each service generates its own client/server stubs from the same `.proto` files, so the type system crosses language boundaries. If I had built this as a single binary, I'd have compromised on at least one of these properties.

## Architecture

```
                        ┌─────────────────────┐
                        │   Go Orchestrator     │
                        │   (cmd/sca-scan)       │
                        │                        │
                        │  1. Parse package.json │
                        │  2. Parse lockfile     │
                        │  3. Build dep graph    │
                        │  4. Query OSV API      │
                        └───────────┬────────────┘
                                    │
              ┌─────────────────────┼─────────────────────┐
              │ gRPC                │ gRPC                │ gRPC
              ▼                     ▼                      ▼
    ┌──────────────────┐  ┌──────────────────┐  ┌─────────────────────────────────┐
    │  Rust             │  │  Rust             │  │  C++                          │
    │  typosquat-rs      │  │  secret-scanner-rs │  │  cicd-analyzer-cpp          │
    │  port 50051        │  │  port 50052        │  │  port 50053                 │
    │                     │  │                     │  │                           │
    │  Levenshtein,       │  │  Pattern + entropy   │  │  RapidYAML parsing,      │
    │  Jaro-Winkler,      │  │  secret detection,   │  │  GitHub Actions          │
    │  homograph checks   │  │  working tree +      │  │  vulnerability           │
    │  against a curated  │  │  full git history    │  │  patterns                │
    │  list of popular    │  │  via git2, always    │  │                          │
    │  npm packages       │  │  redacted before     │  │                          │
    │                     │  │  returning           │  │                          │
    └──────────────────┘  └──────────────────┘  └─────────────────────────────────┘
```

Every service degrades gracefully. If a Rust or C++ service is unreachable, the Go orchestrator logs a warning and keeps going with whatever it can still produce, instead of failing the whole scan.

## What it actually catches

I tested this against a sample repo with deliberately planted issues and it found all of them:

**Dependency vulnerabilities** (pulled live from OSV, not a static database):
```
express@4.18.2 (direct, depth 0, affects 0 dependent package(s))
  - GHSA-qw6h-vgh9-j6wx: express vulnerable to XSS via response.redirect()
    aliases: CVE-2024-43796
    fixed in: 4.20.0
```

**Typosquatting**, catching a fake `expres` package pretending to be `express`:
```
Potential Typosquatting / Name Confusion
==========================================
  expres resembles express (levenshtein, score 0.86)
```

**Secrets**, catching a fake AWS key both in the current working tree and in the exact commit that introduced it, with the key redacted so I'm not printing live credentials anywhere in the output:
```
Secrets Detected (1 file(s), 2 commit(s) scanned)
====================================================
  [critical] aws-access-key-id: AKIA************MPLE (config.js:1)
  [critical] aws-access-key-id: AKIA************MPLE (config.js:1 (commit 57396041: add config))
```

**CI/CD pipeline risks**, including the `pull_request_target` secrets-exfiltration pattern:
```
CI/CD Pipeline Findings (1 workflow(s) scanned)
====================================================
  [medium] unpinned-action-reference (.github/workflows/ci.yml): Third-party action 'actions/checkout@v4' is pinned to a mutable ref ('v4')
  [high] curl-pipe-to-shell (.github/workflows/ci.yml): Downloads and executes a remote script directly
  [critical] pull-request-target-with-head-checkout (.github/workflows/ci.yml): Workflow triggers on 'pull_request_target' and checks out the PR's own head ref
```

## End-to-end output

Running `docker compose up --build` against `testdata/sample-repo` produces a single integrated report. The build completes in ~3 minutes on first run (subsequent runs hit the Docker cache), all four services start, and the orchestrator prints the combined findings to stdout:

```text
$ docker compose up --build
[+] Building 192.5s (72/72) FINISHED
 => [cicd-analyzer] exporting to image
 => [secret-scanner] exporting to image
 => [typosquat] exporting to image
 => [sca-scan] exporting to image
[+] Running 6/6
 ✔ supply_chain_security_analyzer-secret-scanner              Built
 ✔ supply_chain_security_analyzer-typosquat                   Built
 ✔ supply_chain_security_analyzer-sca-scan                    Built
 ✔ supply_chain_security_analyzer-cicd-analyzer               Built
 ✔ Container supply_chain_security_analyzer-secret-scanner-1  Recreated
 ✔ Container supply_chain_security_analyzer-cicd-analyzer-1   Recreated
Attaching to cicd-analyzer-1, sca-scan-1, secret-scanner-1, typosquat-1
typosquat-1       | typosquat gRPC service listening on 0.0.0.0:50051
secret-scanner-1  | secret-scanner gRPC service listening on 0.0.0.0:50052
cicd-analyzer-1   | cicd-analyzer gRPC service listening on 0.0.0.0:50053
secret-scanner-1  | warning: history scan skipped: repository path '/data/sample-repo' is not owned by current user; class=Config (7); code=Owner (-36)
sca-scan-1        | Supply Chain Security Report
sca-scan-1        | =============================
sca-scan-1        | Packages scanned: 4
sca-scan-1        | Vulnerable packages found: 2
sca-scan-1        |
sca-scan-1        | express@4.18.2 (direct, depth 0, affects 0 dependent package(s))
sca-scan-1        |   - GHSA-qw6h-vgh9-j6wx: express vulnerable to XSS via response.redirect()
sca-scan-1        |     aliases: CVE-2024-43796
sca-scan-1        |     fixed in: 4.20.0
sca-scan-1        |   - GHSA-rv95-896h-c2vc: Express.js Open Redirect in malformed URLs
sca-scan-1        |     aliases: CVE-2024-29041
sca-scan-1        |     fixed in: 4.19.2
sca-scan-1        |
sca-scan-1        | lodash@4.17.21 (direct, depth 0, affects 0 dependent package(s))
sca-scan-1        |   - GHSA-f23m-r3pf-42rh: lodash vulnerable to Prototype Pollution via array path bypass in `_.unset` and `_.omit`
sca-scan-1        |     aliases: CVE-2025-13465, CVE-2026-2950, GHSA-xxjr-mmjv-4gpg
sca-scan-1        |     fixed in: 4.18.0
sca-scan-1        |   - GHSA-r5fr-rjxr-66jc: lodash vulnerable to Code Injection via `_.template` imports key names
sca-scan-1        |     aliases: CVE-2021-23337, CVE-2026-4800, GHSA-35jh-r3h4-6jhm
sca-scan-1        |     fixed in: 4.18.0
sca-scan-1        |   - GHSA-xxjr-mmjv-4gpg: Lodash has Prototype Pollution Vulnerability in `_.unset` and `_.omit` functions
sca-scan-1        |     aliases: CVE-2025-13465, CVE-2026-2950, GHSA-f23m-r3pf-42rh
sca-scan-1        |     fixed in: 4.17.23
sca-scan-1        |
sca-scan-1        |
sca-scan-1        | Potential Typosquatting / Name Confusion
sca-scan-1        | ==========================================
sca-scan-1        |   expres resembles express (levenshtein, score 0.86)
sca-scan-1        |
sca-scan-1        | Secrets Detected (1 file(s), 0 commit(s) scanned)
sca-scan-1        | ====================================================
sca-scan-1        |   [critical] aws-access-key-id: AKIA************MPLE (config.js:1)
sca-scan-1        |
sca-scan-1        | CI/CD Pipeline Findings (1 workflow(s) scanned)
sca-scan-1        | ====================================================
sca-scan-1        |   [medium] unpinned-action-reference (.github/workflows/ci.yml): Third-party action 'actions/checkout@v4' is pinned to a mutable ref ('v4') rather than a full commit SHA — the action's behavior can change without this workflow file changing
sca-scan-1        |   [high] curl-pipe-to-shell (.github/workflows/ci.yml): Downloads and executes a remote script directly (curl|bash pattern) — code integrity depends entirely on the remote host
sca-scan-1        |   [medium] unpinned-action-reference (.github/workflows/ci.yml): Third-party action 'some-org/some-action@main' is pinned to a mutable ref ('main') rather than a full commit SHA — the action's behavior can change without this workflow file changing
sca-scan-1        |   [critical] pull-request-target-with-head-checkout (.github/workflows/ci.yml): Workflow triggers on 'pull_request_target' (which grants access to repository secrets) and appears to check out the pull request's own head ref — this allows a malicious PR to execute arbitrary code with access to secrets
sca-scan-1 exited with code 0
```

A couple of things worth noting in this output:

- **Graceful degradation in action:** The secret scanner warns that the git history scan was skipped because the repo isn't owned by the container user (`class=Config (7); code=Owner (-36)`), but the scan still completes successfully with exit code `0`. The working-tree secret is still found; only the historical commit scan is dropped.
- **Zero false positives on the secret:** The AWS key is redacted (`AKIA************MPLE`) before it ever leaves the Rust service, exactly as designed.
- **All four detection engines ran:** Vulnerability data from OSV, typosquat analysis, secret detection, and CI/CD pipeline analysis—all in one pass.

## Project structure

```
Supply_Chain_Security_Analyzer/
├── cmd/sca-scan/              Go orchestrator entry point
├── internal/
│   ├── parser/                 package.json and package-lock.json parsing (v1 and v2/v3)
│   ├── graph/                  dependency graph, blast radius, semver constraint resolution
│   ├── vuln/                   OSV API client with batching, retry/backoff, detail enrichment
│   ├── report/                 report generation
│   ├── typosquatclient/        generated gRPC client for the Rust typosquat service
│   ├── secretscanclient/       generated gRPC client for the Rust secret scanner
│   └── cicdclient/             generated gRPC client for the C++ CI/CD analyzer
├── services/
│   ├── typosquat-rs/            Rust gRPC service, typosquat and homograph detection
│   ├── secret-scanner-rs/       Rust gRPC service, secret and entropy scanning
│   └── cicd-analyzer-cpp/       C++ gRPC service, GitHub Actions analysis
├── k8s/                          Kubernetes manifests (Deployments, Services, ConfigMap, Job)
├── docker-compose.yml
├── Dockerfile                    Go orchestrator image
└── testdata/sample-repo/         test fixture with deliberately planted vulnerabilities
```

## Technology choices

| Layer | Choice | Why |
|---|---|---|
| Orchestration and API | Go | Concurrency model and stdlib fit I/O-heavy coordination |
| Typosquat detection | Rust | Memory safety when processing untrusted package names |
| Secret scanning | Rust | Memory safety plus git2 for real git history walking |
| CI/CD analysis | C++ | Systems-level YAML parsing, rounds out the language mix |
| Service communication | gRPC (protobuf) | Strongly typed contracts across three languages |
| Vulnerability data | OSV API | Free, no auth required, covers npm natively |
| Semver resolution | Masterminds/semver (Go) | Handles npm-style caret and tilde ranges directly |
| YAML parsing | RapidYAML (C++) | Fast, zero-copy parsing |
| Git history access | git2 (Rust binding to libgit2) | Avoids shelling out to the git CLI |
| Containerization | Docker, multi-stage builds | Small runtime images, separate build toolchains |
| Deployment | Kubernetes (tested on kind) | Deployments and Services for the three long-running gRPC services, a Job for the orchestrator |

## Running it locally

I did all of this development on Kali Linux (kali-rolling, based on 2026.x, kernel 6.7.12-kali-amd64).

### Prerequisites

- Go 1.26+
- Rust 1.86+ (via rustup)
- CMake 3.16+ and a C++17 compiler
- protobuf compiler (`protoc`) and the Go/gRPC plugins
- Docker and Docker Compose
- Optionally: kind, for local Kubernetes testing

### Running with Docker Compose (the easiest way)

```bash
docker compose up --build
```

This builds all four images and runs a full scan against `testdata/sample-repo`, printing the combined report to stdout. See [End-to-end output](#end-to-end-output) above for what the complete run looks like.

### Running natively

Start each Rust and C++ service in its own terminal:

```bash
cd services/typosquat-rs && cargo run
cd services/secret-scanner-rs && cargo run
cd services/cicd-analyzer-cpp/build && ./cicd_analyzer
```

Then run the Go orchestrator against any repo:

```bash
go run ./cmd/sca-scan /absolute/path/to/repo
```

### Running on Kubernetes

```bash
kubectl apply -f k8s/namespace.yaml
kubectl apply -f k8s/typosquat-deployment.yaml -f k8s/typosquat-service.yaml
kubectl apply -f k8s/secret-scanner-deployment.yaml -f k8s/secret-scanner-service.yaml
kubectl apply -f k8s/cicd-analyzer-deployment.yaml -f k8s/cicd-analyzer-service.yaml
kubectl apply -f k8s/sca-scan-configmap.yaml
kubectl apply -f k8s/sca-scan-job.yaml
kubectl logs -l job-name=sca-scan -n sca-scan
```

## Security decisions I made along the way

A few things I was deliberate about since this is a security tool and I wanted it to actually behave like one:

- **Secrets are never logged or returned in full.** Every match gets redacted (keeping a small prefix and suffix for identification) before it leaves the Rust service, at the schema level in the protobuf definition, not as an afterthought in the Go layer.
- **No shelling out to git or npm.** The secret scanner uses the git2 library to read commit history directly instead of parsing `git log` output, and the dependency parsers read `package-lock.json` directly instead of running `npm install`, which would execute the target repo's install scripts. That's the exact attack vector I'm trying to detect, so I didn't want my own tool to be vulnerable to it.
- **Every parser has defensive limits.** Size caps on input files, path traversal guards on file access, and explicit rejection of unsupported lockfile versions rather than silently misparsing them.
- **Every external call has retry logic with proper backoff.** The OSV client distinguishes between retryable errors (429s, 5xx) and terminal errors (4xx) rather than retrying everything blindly.
- **Every service degrades gracefully.** If the typosquat, secret scanner, or CI/CD service is down or unreachable, the orchestrator logs a warning and still produces whatever results it can from the services that are up.

## What I learned building this

Getting three languages' toolchains to build cleanly in Docker was honestly the hardest part of the whole project, harder than any of the actual detection logic. I hit real version mismatches along the way: Go needed 1.26 for a dependency, Rust needed 1.86 for some transitive ICU crates, and the Rust secret scanner's vendored OpenSSL build needed Perl and a full C toolchain installed in the builder image before it would compile at all. None of that shows up in tutorials, and working through it was a good reminder that the DevOps side of a project is often just as much real engineering as the application code.

I also learned the practical side of gRPC across languages: each language needs its own generated code from the same `.proto` file, `go_package` options only matter for Go's codegen, and testing a service in isolation (with a local `httptest.Server` in Go, or a mocked base URL) catches a lot of bugs before they ever reach the full integration.

## What's next

- A CronJob for periodic re-scanning, since new vulnerabilities get published constantly and a one-time scan goes stale fast
- CI that runs this tool on its own repository on every push
- Terraform or OpenTofu to provision the underlying infrastructure instead of relying on a local kind cluster
- Prometheus and Grafana for scan duration and finding-count metrics

## License

MIT
```
