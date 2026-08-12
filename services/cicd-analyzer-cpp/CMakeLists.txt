cmake_minimum_required(VERSION 3.16)
project(cicd_analyzer CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

find_package(Protobuf REQUIRED)
find_package(gRPC REQUIRED)

# --- RapidYAML (fetched at configure time; it's typically not packaged
# by system package managers, so FetchContent is the practical path) ---
include(FetchContent)
FetchContent_Declare(
  ryml
  GIT_REPOSITORY https://github.com/biojppm/rapidyaml.git
  GIT_TAG v0.7.2
  GIT_SHALLOW FALSE
)
FetchContent_MakeAvailable(ryml)

# --- Generate C++ code from cicd.proto ---
set(PROTO_FILE ${CMAKE_SOURCE_DIR}/proto/cicd.proto)
set(GENERATED_DIR ${CMAKE_BINARY_DIR}/generated)
file(MAKE_DIRECTORY ${GENERATED_DIR})

get_target_property(PROTOC_EXECUTABLE protobuf::protoc LOCATION)
get_target_property(GRPC_CPP_PLUGIN_EXECUTABLE gRPC::grpc_cpp_plugin LOCATION)

add_custom_command(
  OUTPUT
    ${GENERATED_DIR}/cicd.pb.cc ${GENERATED_DIR}/cicd.pb.h
    ${GENERATED_DIR}/cicd.grpc.pb.cc ${GENERATED_DIR}/cicd.grpc.pb.h
  COMMAND ${PROTOC_EXECUTABLE}
  ARGS
    --cpp_out=${GENERATED_DIR}
    --grpc_out=${GENERATED_DIR}
    --plugin=protoc-gen-grpc=${GRPC_CPP_PLUGIN_EXECUTABLE}
    -I ${CMAKE_SOURCE_DIR}/proto
    ${PROTO_FILE}
  DEPENDS ${PROTO_FILE}
)

add_executable(cicd_analyzer
  src/main.cpp
  src/analyzer.cpp
  ${GENERATED_DIR}/cicd.pb.cc
  ${GENERATED_DIR}/cicd.grpc.pb.cc
)

target_include_directories(cicd_analyzer PRIVATE ${GENERATED_DIR} src)

target_link_libraries(cicd_analyzer
  PRIVATE
    protobuf::libprotobuf
    gRPC::grpc++
    gRPC::grpc++_reflection
    ryml::ryml
)
