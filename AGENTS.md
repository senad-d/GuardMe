# GuardMe

## Purpose

GuardMe is a deny-first security extension for people who want to control which shell commands and local files an AI coding assistant can access.

## Commands

Run these from the repository root. See the [project model](.mission/project.yaml) for the check commands and their scopes.

| Task | Command |
| --- | --- |
| Install locked dependencies | `npm ci --ignore-scripts` |
| Run the full unit and integration test suite | `npm test` |
| Run one test file | `node --test test/policy-evaluate.test.mjs` |
| Run type and script syntax checks | `npm run lint` |
| Start an offline development session over standard input/output | `npm run dev -- --offline --no-tools --no-session --mode rpc` |

## Layout

- `.changeset/` — release change notes.
- `.githooks/` — local pre-commit checks.
- `.github/` — CI and repository contribution templates.
- `.mission/` — project model.
- `.pi/` — local settings and runtime state.
- `dev-shims/` — development-only compatibility shims.
- `docs/` — policy reference, validation guidance, and design notes.
- `img/` — documentation images.
- `scripts/` — validation, packaging, and release utilities.
- `specs/` — design specifications.
- `src/` — extension implementation.
- `test/` — unit, integration, and end-to-end tests.

## Rules

- Keep machine-local environment overrides in the ignored `.env` file. Use synthetic values in test fixtures, including tests for redaction.
- Regenerate captures and reports from their source checks rather than editing the output in `tmp/` or `coverage/`.

## Documents

- [README](README.md) — installation, usage, and troubleshooting.
- [Contributing](CONTRIBUTING.md) — development setup and expectations for pull requests.
- [Project model](.mission/project.yaml) — supported stack, commands, ownership, and checks.
- [Project brief](docs/PROJECT_DEFINITION_BRIEF.md) — intended users, use cases, and architectural goals.
- [Structure guide](docs/STRUCTURE.md) — implementation boundaries and dependency conventions.
- [Engineering guidelines](specs/spec-guidelines.md) — engineering and security conventions.
- [Architecture specification](specs/spec-architecture.md) — design rationale and data flow.
- [Visual guide](docs/DIAGRAMS.md) — diagrams of policy decisions and approval flows.
- [Policy reference](docs/POLICY.md) — policy fields and evaluation behavior.
- [Validation](docs/VALIDATION.md) — smoke tests, end-to-end checks, and hosted validation.
- [Test registry](docs/testing.md) — focused checks for event handling and approvals.
- [Security policy](SECURITY.md) — trust model and private vulnerability reporting.
- [Code of conduct](CODE_OF_CONDUCT.md) — participation standards and private reporting of misconduct.
