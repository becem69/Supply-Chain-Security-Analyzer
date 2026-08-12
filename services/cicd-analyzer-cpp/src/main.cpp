#include "analyzer.h"
#include "cicd.grpc.pb.h"

#include <grpcpp/grpcpp.h>
#include <iostream>
#include <memory>
#include <string>

using cicd::AnalyzeRequest;
using cicd::AnalyzeResponse;
using cicd::CicdAnalyzer;
using cicd::Finding;
using grpc::Server;
using grpc::ServerBuilder;
using grpc::ServerContext;
using grpc::Status;

class CicdAnalyzerServiceImpl final : public CicdAnalyzer::Service {
    Status AnalyzeRepo(ServerContext* context,
                        const AnalyzeRequest* request,
                        AnalyzeResponse* response) override {
        (void)context;

        if (request->repo_path().empty()) {
            return Status(grpc::StatusCode::INVALID_ARGUMENT, "repo_path must not be empty");
        }

        auto result = cicd_analyzer::analyze_repo(request->repo_path());

        for (const auto& f : result.findings) {
            Finding* proto_finding = response->add_findings();
            proto_finding->set_file_path(f.file_path);
            proto_finding->set_rule_id(f.rule_id);
            proto_finding->set_severity(f.severity);
            proto_finding->set_description(f.description);
            proto_finding->set_line_hint(f.line_hint);
        }
        response->set_workflows_scanned(result.workflows_scanned);

        return Status::OK;
    }
};

void run_server() {
    std::string server_address("0.0.0.0:50053"); // distinct port from typosquat (50051) and secret-scanner (50052)
    CicdAnalyzerServiceImpl service;

    ServerBuilder builder;
    builder.AddListeningPort(server_address, grpc::InsecureServerCredentials());
    builder.RegisterService(&service);

    std::unique_ptr<Server> server(builder.BuildAndStart());
    std::cout << "cicd-analyzer gRPC service listening on " << server_address << std::endl;
    server->Wait();
}

int main() {
    run_server();
    return 0;
}
