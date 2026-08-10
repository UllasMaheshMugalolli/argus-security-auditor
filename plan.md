Argus Build Plan
=================

Overview
--------
This plan breaks the Argus project into verifiable phases, each with clear deliverables, acceptance criteria, required files, commands to run, and estimated time. The goal is to keep each phase independently demoable.

Phase 1 — Static Scanner (Week 1-2)
----------------------------------
Goal: Produce a CLI tool that scans a repository with Semgrep and writes findings to Postgres.

Tasks:
- Create repo scaffolding: backend (FastAPI), workers/, infra/docker-compose.yml, cli/ folder.
- Add Semgrep config and example rules (community + one custom rule set for testing).
- Implement CLI: `argus scan --repo <path>` that runs Semgrep, normalizes findings, and inserts into Postgres schema.
- Postgres schema: findings, scans, repos, rules tables.
- Docker Compose: postgres, redis (for later), backend (dev image), and a dev semgrep runner service.
- README: How to run locally with `docker-compose up` and run CLI inside the backend container.

Acceptance criteria / verification:
- `docker-compose up` starts Postgres and app container
- `python -m argus.cli scan --repo /path/to/vuln-app` prints findings and inserts rows into DB
- Provide minimal unit tests for parsing/normalizing Semgrep JSON output

Estimated time: 2 weeks

Phase 2 — Reasoning Agent (Week 2-3)
------------------------------------
Goal: Build ModelProvider abstraction and attach LLM reasoning to static findings.

Tasks:
- Design ModelProvider interface: sync/async methods for `analyzeFinding(context)` returning {score, explanation, trace}
- Implement three providers stubs: groq, gemini, ollama. Each should read config env vars and have a local fallback (mock) for dev.
- Integrate tree-sitter code-context extractor (function + callers) to produce compact context payloads.
- Store agent traces in DB and/or vector store (Chroma) for later playback.

Acceptance criteria:
- For a sample finding, backend attaches `plausibility_score` and `explanation` to DB row
- Tests for ModelProvider contract + one integration test using the mock provider

Estimated time: 1 week

Phase 3 — Sandbox Exploit Verification (Week 3-5)
-------------------------------------------------
Goal: Implement hardened Docker runner that executes LLM-generated PoCs against controlled vulnerable apps.

Tasks:
- Create sandbox runner service that launches ephemeral containers with strict flags: --network=none --read-only --memory=256m --cpus=0.5 --cap-drop=ALL --pids-limit=50
- Define PoC generation contract: LLM produces a script with metadata (language, entrypoint, expected-success-indicator)
- Implement executor that runs the PoC inside a container, captures stdout/stderr, exit code, and artifact files; apply timeouts, resource limits and a strict working directory
- Start with SQL injection PoC flow: LLM generates a curl-based or Python script that demonstrates injection; runner executes against DVWA/WebGoat container in the same compose network but sandboxed appropriately
- Log evidence and mark findings as EXPLOIT_CONFIRMED on success

Acceptance criteria:
- A sample vulnerable instance (DVWA) + runner can demonstrate a confirmed exploit and store evidence log
- Security: runner cannot access host network or files beyond its working dir

Estimated time: 2 weeks

Phase 4 — Fix Agent + GitHub Integration (Week 5-6)
--------------------------------------------------
Goal: Auto-generate patch diffs for confirmed vulnerabilities and open PRs with evidence.

Tasks:
- Implement FixAgent using ModelProvider to produce unified diff
- Integrate GitHub App flow (or local git flow for dev) to open PRs with patch + proof
- Run test suite (if exists) against patched code inside CI container before opening PR

Acceptance criteria:
- For a confirmed exploit, system opens a PR with a patch and exploit evidence in the description

Estimated time: 1-2 weeks

Phase 5 — Dashboard (Week 6-7)
-----------------------------
Goal: Provide a Next.js dashboard that shows scans, findings, exploit evidence, and live reasoning traces.

Tasks:
- Next.js app with pages: /scans, /findings/:id, /evidence/:id
- WebSocket-based live stream for reasoning traces
- Diff viewer component and evidence log viewer

Acceptance criteria:
- Demoable UI showing an end-to-end scan and confirmed exploit

Estimated time: 1 week

Phase 6 — Evaluation Harness (Week 7-8)
--------------------------------------
Goal: Run Argus on labeled datasets (OWASP Benchmark) and report precision/recall.

Tasks:
- Create harness to run scans against OWASP Benchmark test cases and compute precision/recall
- Store results and add a simple reporting page (or a README table)

Acceptance criteria:
- Produce an evaluation report and include it in the repo/README

Estimated time: 1 week

Phase 7 — Deployment + Polish (Week 8+)
--------------------------------------
Goal: Deploy to Oracle Free Tier or similar and record a 90s demo video.

Tasks:
- Prepare production docker-compose / systemd unit or container images
- Use GitHub Actions for CI (build, tests, image push to ghcr)
- Optional: enable Upstash Redis for hosted queue, Supabase for Postgres (if not self-hosting)

Acceptance criteria:
- Live demo link + recorded video

Cross-cutting concerns
----------------------
- Security: sandbox runner hardening notes in README; do not run scans against real production repos without explicit permission
- Config: use 12-factor config via env vars; provide example .env.sample
- Tests: unit tests for parsing/normalization, integration tests for ModelProvider mock and sandbox runner smoke test
- CI: GitHub Actions workflows: test, lint, build

Immediate next actions (after saving this plan)
-----------------------------------------------
- Confirm starting Phase 1 implementation now (scaffold repo + docker-compose + Semgrep CLI)
- If confirmed: scaffold folders and initial docker-compose and minimal FastAPI app

Files to be created first:
- docker-compose.yml
- backend/app (FastAPI skeleton)
- cli/argus_scan.py (entrypoint)
- infra/semgrep/rules/ (example rules)
- README.md and .env.sample

Progress update (2026-07-30)
----------------------------
- Completed: Phase 1 scaffolding files and Semgrep CLI.
- Completed: Postgres schema initialization and scan/finding persistence.
- Completed: Unit tests for parser and DB URL normalization.
- Verified: local scan run successfully persisted `scans=1` and `findings=8`.
- Completed: CLI query features (`--list-scans`, `--list-findings --scan-id <id>`).

Progress update (2026-07-30 — Phase 1 hardening)
--------------------------------------------------
- Refactored: monolithic `cli/argus_scan.py` into 4 modules:
  - `cli/models.py` — Finding, ScanResult dataclasses
  - `cli/scanner.py` — Semgrep execution, JSON parsing, finding normalization
  - `cli/db.py` — all Postgres logic (schema, upserts, queries)
  - `cli/argus_scan.py` — thin CLI entrypoint (argparse-based)
- Added: FastAPI REST API endpoints in `backend/app/main.py`:
  - GET /health, GET /scans, GET /scans/{id}, GET /scans/{id}/findings, POST /scans
  - Pydantic schemas in `backend/app/schemas.py`
  - DB connection management in `backend/app/database.py`
- Added: comprehensive test suite:
  - `tests/test_scanner.py` — 10 unit tests (URL normalize, JSON parse, findings)
  - `tests/test_argus_scan.py` — 4 backward-compat import tests
  - `tests/test_api.py` — 4 API endpoint tests (mocked DB)
  - `tests/test_db.py` — 5 DB integration tests (requires Postgres)
- Verified: 18/18 tests pass (unit + API); DB tests ready for Postgres.
- Added: `requirements.txt` with pinned dependencies.
- Updated: `docker-compose.yml` to install from requirements.txt.
- Updated: `README.md` with architecture diagram, API docs, test instructions.

Phase 1 status: ✅ COMPLETE (scaffold + persistence + API + tests)

Progress update (2026-07-30 — Phase 2 implementation)
------------------------------------------------------
- Created: `agents/` package with full ModelProvider abstraction:
  - `agents/provider.py` — ABC with shared prompt builder + JSON response parser
  - `agents/mock_provider.py` — deterministic mock (severity-based scoring)
  - `agents/groq_provider.py` — Groq Cloud (Llama 3.3 70B)
  - `agents/gemini_provider.py` — Google Gemini (2.0 Flash)
  - `agents/ollama_provider.py` — local Ollama inference
  - `agents/factory.py` — provider factory (reads MODEL_PROVIDER env)
- Created: `agents/context_extractor.py` — tree-sitter based code context:
  - Extracts enclosing function body, class name, imports, intra-file callers
  - Falls back to raw line extraction when tree-sitter is unavailable
- Created: `agents/analyzer.py` — analysis pipeline orchestrator:
  - Fetches findings → extracts context → calls LLM → persists results + traces
- Extended: DB schema with `analysis_results` and `agent_traces` tables
  - ON CONFLICT upsert: one analysis per finding per provider
  - Full trace step storage for dashboard playback
- Extended: CLI with `--analyze --scan-id <id>`, `--list-analyses`, `--provider`
- Extended: FastAPI with 3 new endpoints:
  - POST /scans/{id}/analyze
  - GET /scans/{id}/analyses
  - GET /findings/{id}/analysis
- Tests: 28 new tests across context_extractor, provider, and analyzer
- Verified: 46 passed, 6 skipped (DB), 0 failed

Phase 2 status: ✅ COMPLETE (ModelProvider + context extraction + analysis pipeline)

Progress update (2026-07-30 — Phase 3 implementation)
------------------------------------------------------
- Created: `agents/poc_generator.py` — Synthesizes non-destructive PoC verification scripts via LLM
- Created: `sandbox/` package & `sandbox/runner.py`:
  - Ephemeral sandbox runner with Docker mode (`--read-only`, `--cap-drop=ALL`, `--memory=256m`, `--cpus=0.5`)
  - Subprocess fallback mode with env scrubbing and strict timeouts
- Extended: `cli/db.py` DB schema with `verification_results` table + CRUD helper queries
- Created: `agents/verifier.py` — Orchestrates active exploit verification on findings exceeding plausibility thresholds
- Extended: CLI with `--verify --scan-id <id>`, `--list-verifications`, `--min-score <float>`, `--docker`
- Extended: FastAPI backend with 3 new verification REST endpoints:
  - `POST /scans/{id}/verify`
  - `GET /scans/{id}/verifications`
  - `GET /findings/{id}/verification`
- Tests: Added `test_poc_generator.py`, `test_sandbox_runner.py`, `test_verifier.py`
- Verified: 57 passed, 0 failed

Phase 3 status: ✅ COMPLETE (Sandbox Exploit Verification runner & API)

Progress update (2026-07-31 — Phase 4 implementation)
------------------------------------------------------
- Created: `agents/fix_generator.py` — LLM-driven fix generation with unified diff computation
- Created: `agents/git_ops.py` — Full Git + GitHub integration:
  - Local: branch creation, patch application, commit with structured message
  - Remote: push to origin, open GitHub PRs with evidence body via PyGithub
  - Parses both HTTPS and SSH remote URLs
- Created: `agents/fixer.py` — End-to-end fix pipeline orchestrator:
  - Filters by plausibility score → generates fix → creates branch → commits → pushes → opens PR
  - Optional `--run-tests` flag to run pytest before committing
- Extended: DB schema with `fix_patches` table (status, diff, branch, commit, PR URL)
- Extended: CLI with `--fix`, `--list-fixes`, `--push`, `--run-tests`, `--repo-path`
- Extended: FastAPI with 3 new endpoints:
  - `POST /scans/{id}/fix`
  - `GET /scans/{id}/fixes`
  - `GET /findings/{id}/fix`
- Added: PyGithub to requirements.txt, GITHUB_TOKEN to .env.sample
- Tests: 17 new tests (fix_generator, git_ops with real temp repos, fixer pipeline)
- Verified: 68 passed, 6 skipped (DB), 0 failed

Phase 4 status: ✅ COMPLETE (Fix Agent + GitHub PR Integration)

Progress update (2026-07-31 — Phase 5 completion)
------------------------------------------------------
- Created: `dashboard/` directory with premium dark-themed SPA:
  - `index.html` — Full single-page app with sidebar navigation (6 pages), action buttons, modals, and live streaming console
  - `style.css` — Premium dark theme with glassmorphism, micro-animations, JetBrains Mono font, and live console styling
  - `app.js` — Client-side API client, WebSocket stream consumer, live console logger, action triggers, and modals
- Real-Time Streaming:
  - Added `backend/app/websocket.py` (`ConnectionManager`)
  - Added `@app.websocket("/ws/live-stream")` in `backend/app/main.py`
  - Integrated real-time WebSocket event broadcasting for scans, analyses, verifications, and fixes
- Interactive UI Action Triggers:
  - `+ New Scan` modal & `POST /scans` API call from UI
  - `⚡ Analyze` button for LLM reasoning analysis
  - `🧪 Verify` button for sandbox exploit verification
  - `🛠️ Fix` button for patch generation & PR opening
- Enhanced Code Context:
  - Added `GET /findings/{id}/context` endpoint returning tree-sitter context
  - Interactive Finding Context Modal in UI
- Tests: Added `tests/test_websocket.py`
- Verified: 70 passed, 0 failed, full WebSocket stream & UI triggers tested

Phase 5 status: ✅ COMPLETE (Dashboard + Real-Time Reasoning Stream)





