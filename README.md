# Supply Chain Security Analyzer

A multi-language tool that scans an npm project for supply chain risks. It checks dependencies against known CVEs, flags typosquatted package names, scans for leaked secrets in files and git history, and audits GitHub Actions workflows for dangerous patterns. Built as four separate services in Go, Rust, and C++, talking over gRPC. Deployed with Docker and Kubernetes.

## Requirements

- Go 1.26+
- Rust 1.86+
- CMake 3.16+ and a C++17 compiler
- protoc plus the Go/gRPC codegen plugins
- Docker and Docker Compose
- kind, if you want to test on Kubernetes

## Setup

Clone the repo.

```bash
git clone https://github.com/becem69/Supply-Chain-Security-Analyzer.git
cd Supply-Chain-Security-Analyzer
```

That's it for Docker Compose. For native runs, each service builds normally with its own toolchain (`cargo build`, `go build`, `cmake && make`).

## How to use it

Easiest way, everything in containers:

```bash
docker compose up --build
```

This builds all four images and runs a scan against `testdata/sample-repo`, printing the full report to stdout.

Native way, one terminal per service:

```bash
cd services/typosquat-rs && cargo run
cd services/secret-scanner-rs && cargo run
cd services/cicd-analyzer-cpp/build && ./cicd_analyzer
```

Then in a fourth terminal:

```bash
go run ./cmd/sca-scan /absolute/path/to/repo
```

On Kubernetes:

```bash
kubectl apply -f k8s/namespace.yaml
kubectl apply -f k8s/typosquat-deployment.yaml -f k8s/typosquat-service.yaml
kubectl apply -f k8s/secret-scanner-deployment.yaml -f k8s/secret-scanner-service.yaml
kubectl apply -f k8s/cicd-analyzer-deployment.yaml -f k8s/cicd-analyzer-service.yaml
kubectl apply -f k8s/sca-scan-configmap.yaml
kubectl apply -f k8s/sca-scan-job.yaml
kubectl logs -l job-name=sca-scan -n sca-scan
```

## How it works

Four separate programs run independently. They are not one binary. They talk only over gRPC.

**Go orchestrator** reads `package.json` and `package-lock.json`. It builds a dependency graph, direct and transitive. It queries the OSV vulnerability database over HTTPS for every package and version. It does not do typosquat, secret, or CI/CD analysis itself.

**Rust typosquat service** receives a list of package names over gRPC. It checks each one against a list of popular npm packages using edit distance, phonetic similarity, and homograph checks. It returns only the suspicious matches.

**Rust secret scanner** receives a filesystem path over gRPC. It scans every file in the working tree, then walks the full git history commit by commit using `git2`. It checks for known secret patterns and high-entropy strings. Every match is redacted before it leaves the service.

**C++ CI/CD analyzer** receives a filesystem path over gRPC. It parses every YAML file under `.github/workflows/` with RapidYAML. It checks for unsafe shell commands, unpinned third-party actions, and the `pull_request_target` plus PR-head-checkout pattern that lets an outside PR run code with access to repo secrets.

The Go orchestrator calls all three, one gRPC call each, and merges the results into one report. If a service is down, Go logs a warning and keeps going with whatever it has.

## Example output

Running against the deliberately vulnerable test repo in `testdata/sample-repo`:

```
express@4.18.2 (direct, depth 0, affects 0 dependent package(s))
  - GHSA-qw6h-vgh9-j6wx: express vulnerable to XSS via response.redirect()
    aliases: CVE-2024-43796
    fixed in: 4.20.0

Potential Typosquatting / Name Confusion
==========================================
  expres resembles express (levenshtein, score 0.86)

Secrets Detected (1 file(s), 2 commit(s) scanned)
====================================================
  [critical] aws-access-key-id: AKIA************MPLE (config.js:1)

CI/CD Pipeline Findings (1 workflow(s) scanned)
====================================================
  [critical] pull-request-target-with-head-checkout (.github/workflows/ci.yml):
      Workflow triggers on 'pull_request_target' and checks out the PR's own head ref
```

## Project structure

```
cmd/sca-scan/            Go orchestrator
internal/                Go packages: parser, graph, vuln, report, gRPC clients
services/typosquat-rs/   Rust, typosquat detection
services/secret-scanner-rs/  Rust, secret scanning
services/cicd-analyzer-cpp/  C++, CI/CD analysis
k8s/                      Kubernetes manifests
docker-compose.yml
testdata/sample-repo/     test fixture with planted issues
```

## License

MIT
