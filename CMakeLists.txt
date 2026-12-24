cmake_minimum_required(VERSION 3.22)
project(AgentGuard VERSION 0.1.0 LANGUAGES CXX)

option(AGENTGUARD_ASAN_UBSAN "Enable address and undefined behavior sanitizers" OFF)
option(AGENTGUARD_TSAN "Enable thread sanitizer" OFF)

if(AGENTGUARD_ASAN_UBSAN AND AGENTGUARD_TSAN)
    message(FATAL_ERROR "ASan/UBSan and TSan cannot be enabled together")
endif()

if(AGENTGUARD_ASAN_UBSAN OR AGENTGUARD_TSAN)
    if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux" OR NOT CMAKE_CXX_COMPILER_ID MATCHES "^(GNU|Clang)$")
        message(FATAL_ERROR "Sanitizer builds require Linux with GCC or Clang")
    endif()
    if(AGENTGUARD_ASAN_UBSAN)
        set(sanitizers "-fsanitize=address,undefined")
    else()
        set(sanitizers "-fsanitize=thread")
    endif()
    add_compile_options(${sanitizers} -fno-omit-frame-pointer)
    add_link_options(${sanitizers})
endif()

add_library(agentguard_foundation STATIC src/foundation.cpp)
target_include_directories(agentguard_foundation PUBLIC include)
target_compile_features(agentguard_foundation PUBLIC cxx_std_20)
set_target_properties(agentguard_foundation PROPERTIES CXX_EXTENSIONS OFF)

function(agentguard_warnings target)
    if(MSVC)
        target_compile_options(${target} PRIVATE /W4 /permissive- /Zc:__cplusplus)
    elseif(CMAKE_CXX_COMPILER_ID MATCHES "^(GNU|Clang|AppleClang)$")
        target_compile_options(${target} PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
    endif()
endfunction()
agentguard_warnings(agentguard_foundation)

include(FetchContent)
FetchContent_Declare(nlohmann_json
    URL https://archive.ubuntu.com/ubuntu/pool/universe/n/nlohmann-json3/nlohmann-json3_3.11.3.orig.tar.gz
    URL_HASH SHA256=0d8ef5af7f9794e3263480193c491549b2ba6cc74bb018906202ada498a79406
)
set(JSON_BuildTests OFF CACHE BOOL "Disable dependency tests" FORCE)
set(JSON_Install OFF CACHE BOOL "Disable dependency installation" FORCE)
FetchContent_MakeAvailable(nlohmann_json)

add_library(agentguard_policy STATIC
    src/policy/registry.cpp src/policy/snapshot.cpp
    src/policy/parser.cpp src/policy/evaluator.cpp)
target_include_directories(agentguard_policy PUBLIC include)
target_compile_features(agentguard_policy PUBLIC cxx_std_20)
target_link_libraries(agentguard_policy PRIVATE nlohmann_json::nlohmann_json)
set_target_properties(agentguard_policy PROPERTIES CXX_EXTENSIONS OFF)
agentguard_warnings(agentguard_policy)

find_package(OpenSSL 3.0 REQUIRED COMPONENTS Crypto)
if(NOT OPENSSL_VERSION VERSION_LESS "4.0")
    message(FATAL_ERROR "AgentGuard requires OpenSSL 3.x")
endif()
add_library(agentguard_gateway STATIC src/gateway/authentication.cpp
    src/gateway/request_parser.cpp src/gateway/gateway.cpp)
target_include_directories(agentguard_gateway PUBLIC include)
target_compile_features(agentguard_gateway PUBLIC cxx_std_20)
target_link_libraries(agentguard_gateway PUBLIC agentguard_policy PRIVATE OpenSSL::Crypto nlohmann_json::nlohmann_json)
set_target_properties(agentguard_gateway PROPERTIES CXX_EXTENSIONS OFF)
agentguard_warnings(agentguard_gateway)

if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    add_library(agentguard_filesystem STATIC src/filesystem/executor.cpp)
    target_link_libraries(agentguard_filesystem PUBLIC agentguard_gateway PRIVATE nlohmann_json::nlohmann_json)
    set_target_properties(agentguard_filesystem PROPERTIES CXX_EXTENSIONS OFF)
    agentguard_warnings(agentguard_filesystem)
    add_executable(filesystem_demo examples/filesystem_demo.cpp)
    target_link_libraries(filesystem_demo PRIVATE agentguard_filesystem)
    set_target_properties(filesystem_demo PROPERTIES CXX_EXTENSIONS OFF)
    agentguard_warnings(filesystem_demo)
    find_package(Threads REQUIRED)
    add_library(agentguard_local STATIC src/local/protocol.cpp src/local/socket.cpp)
    target_link_libraries(agentguard_local PUBLIC agentguard_gateway Threads::Threads)
    set_target_properties(agentguard_local PROPERTIES CXX_EXTENSIONS OFF)
    agentguard_warnings(agentguard_local)
    add_executable(agentguard_server src/local/server_main.cpp)
    target_link_libraries(agentguard_server PRIVATE agentguard_local agentguard_filesystem nlohmann_json::nlohmann_json)
    set_target_properties(agentguard_server PROPERTIES CXX_EXTENSIONS OFF)
    agentguard_warnings(agentguard_server)
    add_executable(agentguard_client src/local/client_main.cpp)
    target_link_libraries(agentguard_client PRIVATE agentguard_local nlohmann_json::nlohmann_json)
    set_target_properties(agentguard_client PROPERTIES CXX_EXTENSIONS OFF)
    agentguard_warnings(agentguard_client)
endif()

include(CTest)
if(BUILD_TESTING)
    include(FetchContent)
    # Ubuntu's upstream source mirror is pinned by its archive hash.
    FetchContent_Declare(googletest
        URL https://archive.ubuntu.com/ubuntu/pool/universe/g/googletest/googletest_1.14.0.orig.tar.gz
        URL_HASH SHA256=b948c3ec67f81b2292dc4742f5a412d4447e157ae90bc6a1aae7f234c1057081
    )
    set(gtest_force_shared_crt ON CACHE BOOL "Use shared CRT with GoogleTest" FORCE)
    set(BUILD_GMOCK OFF CACHE BOOL "GoogleMock is not needed" FORCE)
    FetchContent_MakeAvailable(googletest)
    add_executable(foundation_tests tests/foundation_test.cpp)
    target_link_libraries(foundation_tests PRIVATE agentguard_foundation GTest::gtest_main)
    set_target_properties(foundation_tests PROPERTIES CXX_EXTENSIONS OFF)
    agentguard_warnings(foundation_tests)
    include(GoogleTest)
    gtest_discover_tests(foundation_tests DISCOVERY_MODE PRE_TEST)
    find_package(Threads REQUIRED)
    add_executable(policy_tests tests/policy_parser_test.cpp tests/policy_evaluator_test.cpp
        tests/policy_properties_test.cpp tests/policy_concurrency_test.cpp)
    target_link_libraries(policy_tests PRIVATE agentguard_policy GTest::gtest_main Threads::Threads)
    set_target_properties(policy_tests PROPERTIES CXX_EXTENSIONS OFF)
    agentguard_warnings(policy_tests)
    gtest_discover_tests(policy_tests DISCOVERY_MODE PRE_TEST)
    add_executable(gateway_tests tests/gateway_authentication_test.cpp tests/gateway_request_test.cpp
        tests/gateway_dispatch_test.cpp tests/gateway_concurrency_test.cpp)
    target_link_libraries(gateway_tests PRIVATE agentguard_gateway GTest::gtest_main Threads::Threads)
    set_target_properties(gateway_tests PROPERTIES CXX_EXTENSIONS OFF)
    agentguard_warnings(gateway_tests)
    gtest_discover_tests(gateway_tests DISCOVERY_MODE PRE_TEST)
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        add_executable(filesystem_tests tests/filesystem_executor_test.cpp)
        target_link_libraries(filesystem_tests PRIVATE agentguard_filesystem GTest::gtest_main Threads::Threads)
        set_target_properties(filesystem_tests PROPERTIES CXX_EXTENSIONS OFF)
        agentguard_warnings(filesystem_tests)
        gtest_discover_tests(filesystem_tests DISCOVERY_MODE PRE_TEST)
        add_executable(local_tests tests/local_transport_test.cpp)
        target_link_libraries(local_tests PRIVATE agentguard_local GTest::gtest_main)
        set_target_properties(local_tests PROPERTIES CXX_EXTENSIONS OFF)
        agentguard_warnings(local_tests)
        gtest_discover_tests(local_tests DISCOVERY_MODE PRE_TEST)
        find_package(Python3 3.10 REQUIRED COMPONENTS Interpreter)
        foreach(test_name IN ITEMS corrupt_manifest existing_account_refused_before_mutation
                symlink_and_hardlink_refused artifact_hash_mismatch unapproved_build_location
                account_identity_mismatch unexpected_cleanup_entries interrupted_manifest_refused
                unsafe_environment_refused partial_readiness_times_out readiness_eof_and_invalid_message
                subprocess_failure_and_sanitizer diagnostics_redact_credentials profile_environment_and_wrapper
                credential_generation_uses_profile cleanup_refuses_changed_identity_before_mutation
                cleanup_refuses_running_process_before_mutation)
            add_test(NAME ProvisioningValidation.${test_name}
                COMMAND ${Python3_EXECUTABLE} -I -S -B ${CMAKE_CURRENT_SOURCE_DIR}/tests/provisioning_test.py
                ProvisioningValidation.test_${test_name})
        endforeach()
    endif()
endif()
