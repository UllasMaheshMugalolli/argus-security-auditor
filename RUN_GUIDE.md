# 🚀 How to Run Argus (Fresh Start Guide)

Follow these simple steps whenever you start a new terminal session or boot up your machine.

---

## Step 1: Start PostgreSQL Container
Open PowerShell or Terminal and ensure your database is running:

```powershell
docker start argus-postgres
```

*(Note: If the container doesn't exist yet, run:)*
```powershell
docker run -d --name argus-postgres -e POSTGRES_USER=argus -e POSTGRES_PASSWORD=argus -e POSTGRES_DB=argus -p 5432:5432 postgres:15
```

---

## Step 2: Start Argus Server
In your Argus project root directory (`D:\6th SEM\Argus`), run:

```powershell
python -m uvicorn backend.app.main:app --reload --port 8000
```

---

## Step 3: Open Dashboard & API Docs

- **Web Dashboard**: Open [http://localhost:8000/dashboard](http://localhost:8000/dashboard) in your browser.
- **API Documentation**: Open [http://localhost:8000/docs](http://localhost:8000/docs).

---

## ⚡ Using the Dashboard Interface

1. **Start a Scan**:
   - Click **`+ New Scan`** at the top right of the dashboard.
   - Enter your target repo path (e.g. `.`) and click **Run Scan**.

2. **Run AI Analysis**:
   - Select your **Scan ID** in the top dropdown menu.
   - Click **`⚡ Analyze`**. Argus uses your LLM provider (Groq/Gemini) to evaluate vulnerabilities and filter out false positives.

3. **Verify Exploits in Sandbox**:
   - Click **`🧪 Verify`**. Argus generates PoC scripts and executes them inside an isolated sandbox environment.

4. **Auto-Fix & Create GitHub PR**:
   - Click **`🛠️ Fix`**. Argus generates security patches, applies unified diffs, and opens a Pull Request on GitHub.

5. **Live Console**:
   - Expand the bottom **Live Output Console** bar to view streaming WebSocket logs in real-time as tasks run.

---

## 💻 Alternative: Running via CLI

```powershell
# Run Scan + Analysis
python cli/argus_scan.py --repo-path . --analyze --provider groq

# Run Exploit Verification
python cli/argus_scan.py --scan-id 1 --verify

# Generate Fixes & Open PR
python cli/argus_scan.py --scan-id 1 --fix --push
```

---

## 🧪 Run Tests
To run all 70 unit and integration tests:

```powershell
python -m pytest tests/ -v --ignore=tests/test_db.py
```
