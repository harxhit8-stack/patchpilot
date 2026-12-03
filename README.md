# PatchPilot — Evidence-Based Test Failure Diagnosis & Repair (v3)

Full-stack MVP (Python FastAPI Backend + Next.js Frontend) implementing Phases 1–3:
- Deterministic security policy (`diff_policy.py`) with `Path.is_relative_to()`, source directory allowlists, multi-file diff blocking, and symlink/traversal checks.
- Isolated snapshot repair loop (`engine.py`) with secret redaction, timeout handling, evidence hash verification, and persistent disk-backed run history (`backend/artifacts/`).
- Hardened AI providers (`gemini.py` & `bedrock.py`) with timeouts, retries, and strict Pydantic v2 validation.
- Real Amazon CloudWatch Logs & Metrics emitter (`aws/telemetry.py`) with automatic fallback to `LOCAL_STRUCTURED_LOG`.
- Strictly typed Next.js dashboard with run history and all 4 Gate 2 negative security proofs.

## 1. Configure Environment Variables (Required Before Live AI / AWS)

**Never commit real secrets to Git or include `.env` files in ZIP archives.**

1. Copy `backend/.env.example` to `backend/.env` and fill in your credentials (only needed for live Gemini or AWS modes; `local_dev` works with no keys):
   ```powershell
   copy backend\.env.example backend\.env
   ```
2. Copy `frontend/.env.local.example` to `frontend/.env.local`:
   ```powershell
   copy frontend\.env.local.example frontend\.env.local
   ```

## 2. Start the Backend (Terminal 1)
```powershell
cd backend
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -e .
python -m uvicorn patchpilot.api:app --reload --port 8000
```

## 3. Run the Backend Unit & Security Tests
```powershell
cd backend
.venv\Scripts\Activate.ps1
pytest tests/ -v
```

## 4. Start the Frontend (Terminal 2)
```powershell
cd frontend
npm install
npm run dev
```

Open `http://localhost:3000` in your browser.


