# CHIMERA — Backend (Person 1)

FastAPI server that the dashboard talks to. It handles login and roles, uploads, the database, running each job through the analysis engines, live alerts, policies, rules, safety limits and the tamper-evident audit log.

It matches the API the frontend on the `engine` branch expects (`frontend/src/api/client.js`), so the dashboard works against it with no frontend changes.

## Run it

From this `backend/` folder (Ubuntu / WSL):

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements-dev.txt
cp .env.example .env
uvicorn app.main:app --reload --port 8000
```

- API: http://localhost:8000
- Interactive API docs (try every endpoint in the browser): **http://localhost:8000/docs**
- First start creates the database and two users: `admin` / `admin`, `analyst` / `analyst` (change them in `.env`)

### Use it with the dashboard

In `frontend/.env` (on the `engine` branch or after it is merged):

```
VITE_USE_MOCK=false
VITE_API_URL=
```

Run `npm run dev` in `frontend/`. Vite forwards `/api` and `/ws` to `http://localhost:8000`. The login is kept in memory, so a full page refresh signs you out.

### Run the tests

```bash
pytest -q
```

13 tests: login, 401/403 role checks, upload rejection, full pipeline on a benign and a network sample, controls, labels, policies, rules, audit tamper detection, WebSocket auth.

## Dynamic analysis modes

Set `DYNAMIC_MODE` in `.env`:

| Mode | Needs | What happens |
|---|---|---|
| `fake` (default) | nothing | Generates believable events from the file's imports and strings, spread over `FAKE_DYNAMIC_SECONDS`. Good for building the UI and pipeline |
| `replay` | a recorded file | Streams a recorded event file from the sandbox branch, e.g. `REPLAY_FILE=../sandbox/replay/linux_dropper_sample.jsonl`. Realistic events, no VM |
| `sandbox` | KVM, Redis, Person 2's setup | Calls `chimera_sandbox.run_dynamic_job(...)` and reads events from Redis Stream `chimera:events:<job_id>`. Pause/resume/extend/terminate call `control_dynamic_job(...)` |

For `sandbox` mode: `pip install -e ../sandbox/controller`, start Redis (`docker compose up -d redis`), and follow `sandbox/README.md`.

## What happens when a file is uploaded

```
POST /api/jobs
  → check size, SHA-256, must be PE or ELF (LIEF), copy to quarantine (read-only)
  → job UPLOADED → QUEUED, audit entry, duplicate check (same hash + same policy)
  → background pipeline:
      ANALYZING  static engine → static JSON
                 dynamic engine → events → behavior engine → alerts + evidence (live)
      RUN_ENDED / SAFETY_STOPPED
      SCORING    scoring engine → risk, confidence, verdict, report
      REPORTED
```

Job states and allowed moves are in `app/states.py` (from the project document's lifecycle). Anything unexpected ends in `FAILED` with the error stored on the job.

## Folder structure

```
backend/
├── app/
│   ├── main.py            App setup, CORS, startup (create tables, seed data)
│   ├── config.py          Settings from .env, default policy and safety limits
│   ├── database.py        SQLAlchemy engine and sessions
│   ├── models.py          Database tables
│   ├── schemas.py         Request body formats (validation)
│   ├── security.py        Passwords (bcrypt), JWT tokens, get_current_user, require_admin
│   ├── audit.py           Hash-chained audit log: record() and verify()
│   ├── states.py          Job state machine
│   ├── seed.py            First-run users, policy v1, safety limits v1, example rules
│   ├── routers/           One file per group of endpoints
│   │   ├── auth.py        /api/auth/login, /me, /users
│   │   ├── jobs.py        /api/jobs and everything under a job
│   │   ├── policies.py    /api/policies
│   │   ├── rules.py       /api/rules
│   │   ├── admin.py       /api/admin/safety-limits, /api/admin/audit
│   │   └── ws.py          /ws/jobs/{id}?token=  (live alerts)
│   ├── services/
│   │   ├── upload.py      SHA-256, PE/ELF check, quarantine
│   │   ├── pipeline.py    Runs one job end to end
│   │   └── serialize.py   Turns database rows into the JSON the frontend reads; process graph
│   └── engines/           STAND-INS for the other members' engines (same input/output shapes)
│       ├── capabilities.py   Import/event → capability map (shared)
│       ├── static_engine.py  Person 3 replaces analyze()
│       ├── dynamic_engine.py fake / replay / sandbox adapters (Person 2's code plugs in here)
│       ├── behavior_engine.py Person 4 replaces BehaviorTracker
│       └── scoring_engine.py Person 4 replaces score()
├── tests/                 pytest tests
├── requirements.txt
├── requirements-dev.txt   + pytest, httpx
├── docker-compose.yml     PostgreSQL + Redis for later
└── .env.example
```

## Real vs stand-in

| Part | Status |
|---|---|
| Login, JWT, admin/analyst roles, **server-side 403** | Real |
| Database tables, job states, duplicate detection | Real (SQLite by default; PostgreSQL ready) |
| Upload: size limit, SHA-256, PE/ELF check, read-only quarantine | Real |
| Analyst controls (pause/resume/extend/terminate/note), labels | Real (call the sandbox in `sandbox` mode) |
| Safety limits (versioned, admin-only to change, upload duration clamped) | Real |
| Audit log with SHA-256 hash chain + verify endpoint | Real |
| Policies and rules: versioning, activation (admin only) | Real |
| Live alerts over WebSocket | Real (polls the database every second) |
| Process/entity graph for Cytoscape | Real, built from events |
| Static engine | Integrated: bounded ELF/PE parsing, strings, capability clues, evidence, disassembly, function summaries, and capped CFG |
| Behavior engine | **Stand-in**: 3 hard-coded rules + 1 threshold; no DSL, no anomaly model |
| Scoring | **Stand-in**: project-document formulas (noisy-OR risk, coverage-weighted confidence, can-vs-did, blind spots, deciding evidence) |
| Rule validation | **Stand-in**: checks header, braces and `when:` only |
| `POST /api/policies/calibrate`, `POST /api/rules/backtest` | Return **501** until Person 4's engine exists |

## How teammates plug in

- **Person 3 (static):** implemented in `static_analysis/`; `app/engines/static_engine.analyze(path)` delegates to `analyze_static`, and the pipeline persists its normalized result and evidence.
- **Person 2 (sandbox):** set `DYNAMIC_MODE=sandbox`. The adapter in `app/engines/dynamic_engine.py` already calls `run_dynamic_job` and `control_dynamic_job` with the names from `sandbox/README.md`.
- **Person 4 (behavior + scoring):** replace `BehaviorTracker.process()` (event in → alerts and evidence out) and `score()` (everything in → report). Real rule parsing replaces `validate_dsl()` in `app/routers/rules.py`.

## API summary

All under `/api`, all need `Authorization: Bearer <token>` except login and health. Full details at `/docs`.

| Method | Path | Who |
|---|---|---|
| POST | `/auth/login` → `{access_token, token_type, role, username}` | anyone |
| GET | `/auth/me` | signed in |
| POST | `/auth/users` | admin |
| GET / POST | `/jobs` (multipart `file`, `duration_sec`) | signed in |
| GET | `/jobs/{id}`, `/static`, `/events?after_seq=&limit=`, `/events/{event_id}`, `/evidence`, `/alerts`, `/graph`, `/report` | signed in |
| POST | `/jobs/{id}/control` `{action, extend_sec?, note?}` | signed in |
| POST | `/jobs/{id}/label` `{true_label, notes?}` | signed in |
| GET | `/policies`, `/policies/active` | signed in |
| POST | `/policies` `{body, activate}` | signed in (activate: admin) |
| POST | `/policies/{v}/activate`, `/policies/calibrate` | admin |
| GET / POST | `/rules`, `/rules/validate`, `/rules/backtest` | signed in |
| POST | `/rules/{name}/{v}/activate` | admin |
| GET | `/admin/safety-limits` | signed in (read only; the upload page needs the max duration) |
| PUT | `/admin/safety-limits` | admin |
| GET | `/admin/audit?limit=`, `/admin/audit/verify` | admin |
| WS | `/ws/jobs/{id}?token=` | signed in |

## Using PostgreSQL instead of SQLite

```bash
docker compose up -d postgres
```

In `.env`: `DATABASE_URL=postgresql+psycopg://chimera:chimera@localhost:5432/chimera`, then restart. Tables are created on startup.

## Next steps (Person 1)

1. **Celery + Redis:** wrap `run_pipeline()` in a Celery task, then split static and dynamic into a chord so they run in parallel.
2. **Alembic migrations** instead of `create_all`, once the tables stop changing daily.
3. **Server-side PDF export** of the report.
4. **WebSocket token:** the frontend sends it in the URL, so uvicorn's access log prints it. Run with `--no-access-log` when sharing, or move the token to the first WebSocket message.
5. Hook up the real engines as teammates finish them.
