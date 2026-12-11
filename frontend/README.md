# CHIMERA — Frontend (React)

The dashboard for CHIMERA. It runs entirely on **mock (fake) data** for now, so the UI can be built before the backend is ready.

## Run it

Requires Node.js (LTS). From this `frontend/` folder:

```bash
cp .env.example .env   # first time only
npm install            # first time only, and after pulling new dependencies
npm run dev            # then open http://localhost:5173
```

Demo logins:

| Username | Password | Role | Sees |
|---|---|---|---|
| `admin` | `admin` | Admin | Everything, including Safety limits and Audit log |
| `analyst` | `analyst` | Analyst | Home, New analysis, Jobs, Job detail, Report. Admin pages show **403** |

## Folder structure

```
src/
├── main.jsx                  App entry: router + login provider
├── App.jsx                   All routes (URL → page)
├── index.css                 All styles (black and white)
├── api/
│   └── client.js             EVERY call to the backend goes through here
├── mock/
│   └── data.js               Fake data in the shapes from the project document
├── context/
│   ├── AuthContext.jsx       Login state (user, role, token), login(), logout()
│   └── authContextObject.js  The shared context object
├── hooks/
│   ├── useAuth.js            const { user, login, logout } = useAuth()
│   └── useData.js            const { data, loading, error } = useData(loader, "unique-key")
├── components/
│   ├── Layout.jsx            Sidebar + page frame; admin links only for admins
│   ├── ProtectedRoute.jsx    Sends logged-out users to /login, wrong role to /forbidden
│   ├── VerdictBadge.jsx      Malicious / Suspicious / Inconclusive / Likely benign
│   ├── StatusTracker.jsx     Job lifecycle: Uploaded → Queued → Analyzing → Scoring → Reported
│   ├── Gauge.jsx             Risk / Confidence number + bar
│   └── Placeholder.jsx       Dashed box for parts not built yet
└── pages/
    ├── Login.jsx             /login
    ├── Home.jsx              /                 counts by verdict, running jobs, recent jobs
    ├── Upload.jsx            /upload           file + policy + threshold profile + duration
    ├── Jobs.jsx              /jobs             archive table with search and verdict filter
    ├── JobDetail.jsx         /jobs/:id         header, status tracker, tab switcher
    ├── job/
    │   ├── LiveTab.jsx       process tree, alerts, controls, notes
    │   ├── StaticTab.jsx     sections, imports, strings, disassembly, CFG
    │   ├── EventsTab.jsx     event timeline with type filter
    │   └── EvidenceTab.jsx   evidence records + raw-event drill-down
    ├── Report.jsx            /jobs/:id/report  verdict, gauges, why, can-vs-did, blind spots...
    ├── SafetyLimits.jsx      /admin/safety     admin only
    ├── AuditLog.jsx          /admin/audit      admin only
    ├── Forbidden.jsx         /forbidden        403
    └── NotFound.jsx          *                 404
```

## What's done and what's left

Dashed boxes in the UI mark parts still to build.

| Area | Status | Owner |
|---|---|---|
| Login, roles, 403 redirect | Working with mock users | Person 1 connects to real auth |
| Upload form | Working with mock response | Person 1 connects to real upload |
| Jobs list, search, filter | Working | — |
| Job detail: Static tab | Tables working; CFG is a text placeholder | Person 3 (data) + Person 4 (graph view) |
| Job detail: Live tab | Alerts list, controls, notes working; process tree is a text placeholder | Person 4: Cytoscape.js tree, WebSocket alerts |
| Job detail: Events, Evidence | Working, incl. "Raw events" drill-down | — |
| Report | Most sections working; process graph and timeline are placeholders | Person 4 |
| Export PDF | Uses the browser's print dialog for now | Person 1/4: server-side PDF later |
| Safety limits, Audit log | Display only | Person 1: save + hash-chain check |
| Rules, Policies, Calibration pages | Not started (should-have) | Person 4 |

## Switching from mock data to the real backend

1. In `.env`, set `VITE_USE_MOCK=false` and optionally set `VITE_API_URL` to the backend origin, then restart `npm run dev`.
2. With an empty `VITE_API_URL`, Vite proxies `/api` and `/ws` to `http://localhost:8000`.
3. Sign-in tokens are held in memory only. A page refresh requires signing in again.

`.env` is personal to each machine and is not committed to Git; `.env.example` is the shared template.

The frontend follows the canonical API contract under `/api`:

| Function | Method + path | Returns |
|---|---|---|
| `login` | `POST /api/auth/login` | `{ access_token, token_type, role, username }` |
| `getJobs` | `GET /api/jobs?limit=` | list of jobs |
| `getJob` | `GET /api/jobs/:id` | one job |
| `uploadSample` | `POST /api/jobs` (multipart: `file`, `duration_sec`) | job response |
| `getStatic` | `GET /api/jobs/:id/static` | normalized static JSON |
| `getEvents` | `GET /api/jobs/:id/events?after_seq=&limit=` | list of CES events |
| `getEvidence` | `GET /api/jobs/:id/evidence` | list of evidence records |
| `getAlerts` | `GET /api/jobs/:id/alerts` | list of alerts |
| `getReport` | `GET /api/jobs/:id/report` | report JSON |
| `sendControl` | `POST /api/jobs/:id/control` | `{ ok }` |
| `getPolicies` | `GET /api/policies` | list of policy versions |
| `getSafetyLimits` | `GET /api/admin/safety-limits` | limits object |
| `getAuditLog` | `GET /api/admin/audit?limit=` | list of audit entries |

The backend contract is authoritative; mock data in `src/mock/data.js` remains available when `VITE_USE_MOCK=true`.

## Adding a new page

1. Create `src/pages/MyPage.jsx`.
2. Add a route in `src/App.jsx`. Wrap it in `<ProtectedRoute role="admin">` if it's admin-only.
3. Add a link in `src/components/Layout.jsx`.
4. If it needs data, add a function in `src/api/client.js` and mock data in `src/mock/data.js`, then load it with `useData(() => myFunction(id), \`myFunction:${id}\`)`. The key must change whenever the data should reload.

## Team workflow

One branch per task → push the branch → Pull Request into `main` → someone reviews → merge.

```bash
git checkout main && git pull
git checkout -b my-task
# work, then:
git add . && git commit -m "Describe the change"
git push -u origin my-task
```
