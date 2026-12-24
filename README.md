# AgentGuard

AgentGuard is a proposed model-independent runtime security gateway for AI tool requests. An agent proposes an action. A separate enforcement boundary authenticates the caller, evaluates policy and controls access to protected tools.

## Status

Milestone 0 is the design baseline. There is no implemented gateway, policy engine, tool executor or model integration yet. Security properties described here are requirements awaiting implementation and verification.

## Architecture

An untrusted agent sends a structured request to the gateway. The gateway authenticates and validates it, consults a deterministic C++ policy engine and either denies it, requests human approval or dispatches an authorized action to a restricted executor. Protected services also enforce resource permissions. See the [architecture](docs/architecture.md) and [threat model](docs/threat-model.md).

## Design documents

- [Requirements](docs/requirements.md)
- [Policy semantics](docs/policy-semantics.md)
- [Request and decision contracts](docs/contracts.md)
- [Verification strategy](docs/verification.md)
- [Milestone roadmap](docs/roadmap.md)
- [Core architecture decision](docs/decisions/0001-core-architecture.md)
- [Transport and deployment decision](docs/decisions/0002-transport-and-deployment.md)

## Planned stack

C++20 and CMake for policy evaluation, Python and FastAPI for application integration, PostgreSQL for persistent state, React and TypeScript for the dashboard, Ollama for local inference and MCP for client compatibility. GoogleTest, Pytest and GitHub Actions are planned for verification. Docker Compose and Mailpit support synthetic local demonstrations. gRPC and Protobuf will be considered if a process boundary warrants them.

## Development

M0 requires Git and a Markdown editor. Read the design documents together when changing a security requirement. Record consequential decisions in `docs/decisions/` and update the roadmap and verification plan as needed.

Run `git diff --check` to check unstaged whitespace and `git diff --cached --check` for staged changes. Review links and requirement identifiers in the documents. Runtime build and test commands will be added with the corresponding implementation milestones.
