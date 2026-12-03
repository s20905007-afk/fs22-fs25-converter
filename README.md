# FS22 → FS25 Mod Converter (MVP)

A local-first MVP for inspecting FS22 ZIP mods and producing a cautious, partially patched ZIP.
The first fixture used during development is `FS22_BIZONEK.zip` (not redistributed in this repository).

## Current scope
- Safe ZIP inspection (path traversal, symlink, entry count, expanded-size limits)
- `modDesc.xml` inspection and configurable `descVersion` patch
- XML well-formedness checks
- I3D inventory and shader-reference discovery
- Color-mask filename/reference inventory (diagnostic only)
- Static Lua deprecated-pattern lint (diagnostic only; no Lua rewriting)
- JSON + standalone HTML report
- Output ZIP preserves all non-patched entries

## Important accuracy/safety rules
- The target FS25 `descVersion` is **not guessed**. Set `FS25_DESC_VERSION` only after verifying it against the installed FS25 version / official GIANTS materials.
- No automatic shader XML substitution, UDIM channel remapping, mesh/I3D editing, or Lua rewrite is performed.
- A detected reference is not automatically classified as incompatible. Findings are labeled for review.
- This MVP does not provide production authentication, durable job queue, cloud storage, or 30-day retention yet.
- Only upload mods you own or are authorized to modify.

## Run locally

### Backend
```bash
cd backend
python -m venv .venv
# Windows: .venv\Scripts\activate
# macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload
```

Optional, after verifying the FS25 target version:
```bash
# Windows PowerShell
$env:FS25_DESC_VERSION="YOUR_VERIFIED_VALUE"
# macOS/Linux
export FS25_DESC_VERSION="YOUR_VERIFIED_VALUE"
```

API docs: http://127.0.0.1:8000/docs

### Frontend
```bash
cd frontend
npm install
npm run dev
```
Open the Vite URL (normally http://127.0.0.1:5173).

## MVP limitations
This is a working starter, not a production public service. Before public deployment add:
- real auth (Argon2/bcrypt + secure sessions), per-user authorization and audit log
- durable worker (Redis + RQ/Celery), rate limiting and quotas
- object storage with lifecycle TTL, malware scanning and isolated workers
- stricter XML schema/rule-pack validation and signed/versioned rule packs
- tests against known FS25-good and FS25-bad fixtures

## Hosted version (no local installation)

The repository includes a Dockerfile and Render Blueprint. Push this folder to a GitHub repository, then in Render choose **New → Blueprint**, connect the repository, and deploy the `render.yaml` service. Render will build the React frontend and FastAPI backend into one web service. After deployment, open the `onrender.com` URL Render gives you; no Python or Node.js installation is needed on your Windows PC.

**Important:** this is still an MVP. Analysis artifacts are held in process memory and can disappear when the service restarts; there is no login, durable storage, queue, or multi-user isolation yet. Do not treat it as a production service for private or valuable mods. The configured service uses a paid Render Starter instance; hosting costs are charged by Render. Do not add a verified FS25 `descVersion` until it has been checked against the target game version.
