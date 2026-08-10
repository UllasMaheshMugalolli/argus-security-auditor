# Argus — AI-Assisted Security Auditor

Phase 1: Static Scanner (Semgrep + Postgres persistence)

## Architecture

```
cli/
  argus_scan.py    # CLI entrypoint (scan, list-scans, list-findings)
  scanner.py       # Semgrep execution & JSON parsing
  db.py            # Postgres persistence layer
  models.py        # Dataclasses (Finding, ScanResult)

backend/app/
  main.py          # FastAPI REST API
  database.py      # DB connection management
  schemas.py       # Pydantic request/response models

tests/
  test_scanner.py      # Scanner unit tests
  test_db.py           # DB integration tests
  test_argus_scan.py   # CLI backward-compat tests
  test_api.py          # FastAPI endpoint tests

infra/semgrep/rules/   # Custom Semgrep rules
```

## Quickstart (dev)

### 1. Start services

```bash
docker-compose up -d
```

### 2. Install Python dependencies (local dev)

```bash
pip install -r requirements.txt
```

### 3. Run a scan via CLI

```powershell
# Windows
$env:DATABASE_URL="postgresql://argus:argus@localhost:5432/argus"
python cli/argus_scan.py --repo "D:\6th SEM\Argus"
```

```bash
# Linux/macOS
DATABASE_URL="postgresql://argus:argus@localhost:5432/argus" \
  python cli/argus_scan.py --repo /path/to/repo
```

### 4. Inspect stored data

```powershell
python cli/argus_scan.py --list-scans
python cli/argus_scan.py --list-findings --scan-id 1
```

### 5. Use the REST API

The FastAPI backend runs on port 8000 (via docker-compose or locally):

```bash
# Local dev
uvicorn backend.app.main:app --reload --port 8000
```

**Endpoints:**

| Method | Path                        | Description                |
|--------|-----------------------------|----------------------------|
| GET    | `/health`                   | Liveness probe             |
| GET    | `/scans`                    | List all scans             |
| GET    | `/scans/{id}`               | Get scan details           |
| GET    | `/scans/{id}/findings`      | List findings for a scan   |
| POST   | `/scans`                    | Trigger a new scan         |

**POST /scans** body:
```json
{
  "repo_path": "D:\\projects\\my-app",
  "rules_dir": null
}
```

### 6. Run tests

```powershell
# Unit tests (no DB needed)
python -m pytest tests/test_scanner.py tests/test_argus_scan.py tests/test_api.py -v

# DB integration tests (requires running Postgres)
$env:DATABASE_URL="postgresql://argus:argus@localhost:5432/argus"
python -m pytest tests/test_db.py -v

# All tests
python -m pytest tests/ -v
```

## Configuration

See `.env.sample` for all environment variables:

| Variable           | Description                           | Default                                          |
|--------------------|---------------------------------------|--------------------------------------------------|
| `DATABASE_URL`     | Postgres connection URL               | `postgresql://argus:argus@localhost:5432/argus`   |
| `SEMGREP_RULES_DIR`| Path to custom rules                 | `infra/semgrep/rules`                            |
| `REDIS_URL`        | Redis URL (for future worker queue)   | `redis://redis:6379/0`                           |

## Notes

- The backend auto-creates DB tables on startup via the lifespan hook.
- The CLI auto-creates tables when DATABASE_URL is set.
- The `semgrep` service in docker-compose is available for running scans inside containers.
- See `plan.md` for the full multi-phase roadmap (Phase 1 → Phase 7).
