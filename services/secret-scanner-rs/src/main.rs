mod entropy;
mod git_walker;
mod patterns;

use std::path::PathBuf;
use tonic::{transport::Server, Request, Response, Status};

pub mod secretscan {
    tonic::include_proto!("secretscan");
}

use secretscan::secret_scanner_server::{SecretScanner, SecretScannerServer};
use secretscan::{ScanRequest, ScanResponse, SecretFinding as ProtoFinding};

#[derive(Default)]
pub struct SecretScannerService;

#[tonic::async_trait]
impl SecretScanner for SecretScannerService {
    async fn scan_repo(
        &self,
        request: Request<ScanRequest>,
    ) -> Result<Response<ScanResponse>, Status> {
        let req = request.into_inner();
        let repo_path = PathBuf::from(&req.repo_path);

        if !repo_path.exists() {
            return Err(Status::invalid_argument(format!(
                "repo path does not exist: {}",
                req.repo_path
            )));
        }

        let mut proto_findings = Vec::new();
        let files_scanned: i32;
        let mut commits_scanned = 0;

        // Working tree scan — always runs, regardless of include_history.
        match git_walker::scan_working_tree(&repo_path) {
            Ok(wt_findings) => {
                let mut seen_files = std::collections::HashSet::new();
                for wf in wt_findings {
                    seen_files.insert(wf.file_path.clone());
                    proto_findings.push(ProtoFinding {
                        file_path: wf.file_path,
                        line_number: wf.finding.line_number as i32,
                        rule_id: wf.finding.rule_id,
                        severity: wf.finding.severity,
                        redacted_match: wf.finding.redacted_match,
                        commit_hash: String::new(),
                        commit_summary: String::new(),
                        entropy_score: wf.finding.entropy_score.unwrap_or(0.0),
                    });
                }
                files_scanned = seen_files.len() as i32;
            }
            Err(e) => {
                return Err(Status::internal(format!(
                    "working tree scan failed: {}",
                    e
                )));
            }
        }

        // History scan — only if requested, since walking full commit
        // history is significantly more expensive than a working-tree pass.
        if req.include_history {
            match git_walker::scan_history(&repo_path) {
                Ok((history_findings, commit_count)) => {
                    commits_scanned = commit_count as i32;
                    for hf in history_findings {
                        proto_findings.push(ProtoFinding {
                            file_path: hf.file_path,
                            line_number: hf.finding.line_number as i32,
                            rule_id: hf.finding.rule_id,
                            severity: hf.finding.severity,
                            redacted_match: hf.finding.redacted_match,
                            commit_hash: hf.commit_hash,
                            commit_summary: hf.commit_summary,
                            entropy_score: hf.finding.entropy_score.unwrap_or(0.0),
                        });
                    }
                }
                Err(e) => {
                    // Not every scanned path is guaranteed to be a git repo
                    // (e.g. a plain extracted tarball) — treat history-scan
                    // failure as non-fatal, since working-tree results are
                    // still valid and useful on their own.
                    eprintln!("warning: history scan skipped: {}", e);
                }
            }
        }

        Ok(Response::new(ScanResponse {
            findings: proto_findings,
            files_scanned,
            commits_scanned,
        }))
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Disable libgit2's "dubious ownership" check. This safety feature
    // exists to stop git from operating on a repo an attacker planted
    // in a shared directory you don't own — but this service's entire
    // job is to scan repos mounted into it by the orchestrator, which
    // will almost never share UID with the container user. The
    // ownership check adds no real security value here since the
    // container's only filesystem access is the explicitly mounted
    // scan target.
    unsafe {
        git2::opts::set_verify_owner_validation(false)?;
    }

    let addr = "0.0.0.0:50052".parse()?; // different port from typosquat (50051)
    let service = SecretScannerService::default();

    println!("secret-scanner gRPC service listening on {}", addr);

    Server::builder()
        .add_service(SecretScannerServer::new(service))
        .serve(addr)
        .await?;

    Ok(())
}
