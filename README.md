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

## How the programs actually talk to each other, and what each one does

This is the part that's easy to gloss over, so here it is explicitly: these are four separate operating system processes, not four modules inside one binary. Each one is started independently (`cargo run`, `./cicd_analyzer`, `go run ./cmd/sca-scan`, or as separate containers/pods), and none of them share memory or call each other's functions directly. They talk exclusively over the network, using gRPC.

**What gRPC actually does here.** Every service pair shares a `.proto` file (for example `proto/typosquat.proto`) that defines the exact shape of every request and response as a set of typed messages, plus the RPC methods a client can call (`CheckBatch`, `ScanRepo`, `AnalyzeRepo`). At build time, `protoc` generates language-specific client and server code from that same `.proto` file: Go gets a `TyposquatDetectorClient` interface, Rust gets a `tonic`-generated trait, C++ gets a `grpc++` service stub. None of these generated files are hand-written; they're regenerated from the `.proto` source, which is the single source of truth for the contract. When the Go orchestrator calls `client.CheckBatch(ctx, names)`, that call gets serialized into a binary Protocol Buffers payload, sent over a plain TCP connection to `typosquat:50051` (or `localhost:50051` when running natively), deserialized on the Rust side into the equivalent Rust struct, processed, and the response makes the same trip back. Each of the three servers (`typosquat-rs`, `secret-scanner-rs`, `cicd-analyzer-cpp`) does nothing but sit in a loop (`Server::builder()...serve(addr).await` in Rust, `server->Wait()` in C++) waiting for exactly these typed requests and returning typed responses. There's no shared filesystem state between them and no shared process memory; the Protocol Buffers messages are the entire interface.

**What each program actually does, concretely:**

- **`cmd/sca-scan` (Go)** never analyzes anything itself beyond dependency parsing and OSV querying. Its job is orchestration: read two files off disk, build a graph, make one HTTP call chain to OSV, make three separate gRPC calls (one per specialist), and merge everything into one report. It has no knowledge of what a typosquat looks like or what a leaked secret's regex pattern is; that logic doesn't exist in the Go codebase at all.
- **`typosquat-rs`** only ever receives a list of strings (package names) and returns a list of findings. It has no idea what a lockfile is, has never seen a CVE, and doesn't touch the filesystem at all beyond loading its embedded reference list at startup.
- **`secret-scanner-rs`** is the only service that receives a filesystem path instead of pre-extracted data, because it needs to walk files and git history directly. It never sees the dependency graph or the vulnerability data; it doesn't know or care what packages are installed.
- **`cicd-analyzer-cpp`** also receives a filesystem path, but only ever looks inside `.github/workflows/`. It has no concept of dependencies, versions, or secrets.

Each service is deliberately narrow. None of them could function as a replacement for another, and that's intentional: the Go orchestrator is the only piece of code in the whole system that knows how to combine all four categories of finding into one coherent report.

## How a scan actually runs, start to finish

Concretely, here's what happens when you run `go run ./cmd/sca-scan /path/to/repo` (or the Compose/K8s equivalent), in order:

1. **Go reads `package.json`** off disk and extracts the direct dependencies and their version ranges (e.g. `express: ^4.18.2`).
2. **Go reads `package-lock.json`**, detects whether it's the old nested format (npm 5/6) or the new flat format (npm 7+), and extracts every resolved package name and exact version, direct and transitive.
3. **Go builds the dependency graph in memory**, resolving each `package.json` version range against the exact versions in the lockfile using semver matching, wiring up parent/child edges so it knows the full transitive tree and can compute blast radius and depth later.
4. **Go sends every package name and version to the OSV API** in batches of up to 1000, over plain HTTPS, no gRPC involved here since OSV is an external public service, not one of the four internal services.
5. **Go enriches the results**, making one follow-up HTTPS call per unique vulnerability ID found, to pull the summary, CVE aliases, and fixed version, since OSV's batch endpoint only returns bare IDs.
6. **Go opens a gRPC connection to `typosquat-rs`** and sends the full list of package names in a single `CheckBatch` call. Rust runs Levenshtein, Jaro-Winkler, and homograph checks against each one and returns only the ones that matched, with a reason and score attached.
7. **Go opens a gRPC connection to `secret-scanner-rs`** and sends the repo's filesystem path with `include_history: true`. Rust walks every file in the working tree, then separately walks every commit in git history via `git2`, running the ten regex signatures and the entropy check on every line, redacting any match before it's even put into the response struct.
8. **Go opens a gRPC connection to `cicd-analyzer-cpp`** and sends the same repo path. C++ finds every `.yml`/`.yaml` file under `.github/workflows/`, parses each with RapidYAML, and walks the parse tree checking every `run:` and `uses:` entry against the six rules, plus a separate cross-check for the `pull_request_target` pattern that looks at both the trigger declaration and the checkout step together.
9. **Go merges all four result sets** into the final report, sorting vulnerability findings by blast radius (most-depended-upon package first) and printing everything to stdout.

If step 6, 7, or 8 fails to connect (service down, network issue), Go catches that specific error, prints a warning to stderr, and continues to the next step rather than aborting. The vulnerability report from steps 1 to 5 is unaffected either way, since it doesn't depend on any of the three gRPC services being up.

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
    ┌──────────────────┐  ┌──────────────────┐  ┌───────────────────┐
    │  Rust             │  │  Rust             │  │  C++               │
    │  typosquat-rs      │  │  secret-scanner-rs │  │  cicd-analyzer-cpp │
    │  port 50051        │  │  port 50052        │  │  port 50053        │
    │                     │  │                     │  │                     │
    │  Levenshtein,       │  │  Pattern + entropy   │  │  RapidYAML parsing, │
    │  Jaro-Winkler,      │  │  secret detection,   │  │  GitHub Actions      │
    │  homograph checks   │  │  working tree +      │  │  vulnerability        │
    │  against a curated  │  │  full git history    │  │  patterns              │
    │  list of popular    │  │  via git2, always    │  │                        │
    │  npm packages       │  │  redacted before     │  │                        │
    │                     │  │  returning           │  │                        │
    └──────────────────┘  └──────────────────┘  └───────────────────┘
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

This builds all four images and runs a full scan against `testdata/sample-repo`, printing the combined report to stdout.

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
