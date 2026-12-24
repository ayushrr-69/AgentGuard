# 0001 — Core architecture

## Status

Accepted for the M0 design baseline. Revisit if implementation evidence changes the tradeoffs.

## Decision

Use a small C++20 policy library with explicit inputs and decisions. CMake builds it and GoogleTest exercises its behavior. Keep authentication, approval state and execution in the gateway and its restricted components. Python and FastAPI support the application API and model orchestration. PostgreSQL is planned for durable application and approval state with transactional updates.

React and TypeScript support the later dashboard. Ollama supplies local inference and MCP provides an external client adapter. Pytest covers Python and integration tests. GitHub Actions will run automated checks when workflows are introduced. Mailpit captures synthetic local email. Docker Compose describes the demonstration services.

## Tradeoffs

C++20 offers explicit control over the core and matches the project's learning goals. Memory safety and interface testing remain necessary. FastAPI makes application integration straightforward while keeping policy decisions in the core. PostgreSQL adds operational cost but provides transactions for concurrent approval claims. React and TypeScript support a typed dashboard at the cost of a separate frontend build. Ollama makes local model experiments practical within hardware limits. MCP adds interoperability and requires the same enforcement on every tool path. Compose improves reproducibility and Mailpit captures local messages. CMake and GoogleTest support portable core builds and deterministic tests. Pytest covers application behavior and GitHub Actions records repeatable CI evidence.

M0 implements the build foundation only. GoogleTest 1.14.0 is fetched from the Ubuntu source mirror with a fixed SHA-256. The foundation library exposes build metadata and has no policy or tool interfaces.

## Consequences

The policy engine can be tested without a model or network. Separate responsibilities require explicit contracts and careful identity propagation. C++ integration introduces a build and interface maintenance cost. Keep the library small and avoid embedding application state in it.
