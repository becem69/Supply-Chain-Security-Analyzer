mod detector;
mod popular_packages;

use tonic::{transport::Server, Request, Response, Status};

pub mod typosquat {
    tonic::include_proto!("typosquat");
}

use typosquat::typosquat_detector_server::{TyposquatDetector, TyposquatDetectorServer};
use typosquat::{
    BatchCheckRequest, BatchCheckResponse, CheckRequest, CheckResponse, Finding as ProtoFinding,
};

#[derive(Default)]
pub struct TyposquatService;

#[tonic::async_trait]
impl TyposquatDetector for TyposquatService {
    async fn check_package(
        &self,
        request: Request<CheckRequest>,
    ) -> Result<Response<CheckResponse>, Status> {
        let name = request.into_inner().package_name;
        Ok(Response::new(check_single(&name)))
    }

    async fn check_batch(
        &self,
        request: Request<BatchCheckRequest>,
    ) -> Result<Response<BatchCheckResponse>, Status> {
        let names = request.into_inner().package_names;
        let results = names.iter().map(|n| check_single(n)).collect();
        Ok(Response::new(BatchCheckResponse { results }))
    }
}

fn check_single(name: &str) -> CheckResponse {
    let findings = detector::analyze(name);
    let is_suspicious = !findings.is_empty();

    CheckResponse {
        package_name: name.to_string(),
        is_suspicious,
        findings: findings
            .into_iter()
            .map(|f| ProtoFinding {
                suspected_target: f.suspected_target,
                reason: f.reason,
                similarity_score: f.similarity_score,
            })
            .collect(),
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let addr = "0.0.0.0:50051".parse()?;
    let service = TyposquatService::default();

    println!("typosquat gRPC service listening on {}", addr);

    Server::builder()
        .add_service(TyposquatDetectorServer::new(service))
        .serve(addr)
        .await?;

    Ok(())
}
