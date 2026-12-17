# TrustLane

**A multi-tenant freelance marketplace with milestone escrow**

CY-351 Web Application Security, Fall 2026 | Department of Cyber Security, Air University | Instructor: Mr. Ahmad Nawaz | Section: BSCYS-7-A

Repository: https://github.com/A1Alpha003/TrustLane (private) - branches `vulnerable` (tag `v0.2-vuln-complete`) and `hardened` (tag `v1.0-final`, final submission)

> **Educational use only.** This repository intentionally contains security vulnerabilities on the `vulnerable` branch.
> Run it only on a local, isolated machine. Never deploy it to a public network. All data is synthetic.

## Team
| Member | Reg. No. | Primary ownership |
|---|---|---|
| Anas Zeeshan (Lead) | 231250 | Auth/sessions, admin and audit, CORS/CSRF, repo hygiene |
| Alyan Gulzar | 231304 | Contracts, milestones, disputes, wallet/escrow ledger |
| Saad Bin Arif | 231310 | Frontend (plain HTML/JS, see below), file module, messaging, Docker, API tests |

## What it is
Clients hire freelancers or agencies. Contract value is split into milestones, funded into escrow, delivered via file upload, approved and released to the freelancer's wallet. Disputes are resolved by an arbitrator. Roles: Client, Freelancer, Agency Manager, Arbitrator, Platform Admin.

## Branch strategy
| Branch / tag | Purpose |
|---|---|
| `main` | Docs, threat model, findings log, PoC scripts, compose files (protected, PR + review) |
| `vulnerable` | TrustLane-Vuln. Every flaw is marked `// VULN-Vnn` in code |
| `hardened` | TrustLane-Hardened. Same features; every fix marked `// FIX-Vnn` |
| `feature/<name>` | Short-lived work branches, merged by PR |
| Tags | `v0.1-skeleton` (Wk 11), `v0.2-vuln-complete` (Wk 12), `v0.3-hardened` (Wk 13), `v1.0-final` (Wk 14) |

Rules: no direct pushes to `main`, `vulnerable` or `hardened`; small regular commits from all members; hardened fixes committed one vulnerability at a time.

## Status
| Phase | Tag | State |
|---|---|---|
| 0 Scope Pack | - | Submitted |
| 1 Vulnerable skeleton + threat model | `v0.1-skeleton` | Done: auth, 5 roles, 20 entry points, schema + seed, threat model |
| 2 Complete vulnerable build + findings | `v0.2-vuln-complete` | Done: all 9 modules live, 14/14 planned vulnerabilities, chained exploit, Findings Log |
| 3 Hardened build + draft report | `v0.3-hardened` | Done: all 14 fixes applied (FIX-Vnn tagged), every Phase 2 attack retested and fails, draft report with CP mapping + trade-offs |
| 4 Final | `v1.0-final` | **This commit**: corrected hardened build (Phase 3 fixes, see CHANGES.md), Phase 4 frontend, final report, live demo script, individual viva prep guide |

## Structure
```
trustlane/
  backend/        # Node.js 20 + Express API (/api/v1): src/routes, src/middleware, src/seed.js
  frontend/       # index.html: single-file UI (plain HTML/JS, strict CSP); update-csp.js recomputes its CSP hashes
  db/schema.sql   # PostgreSQL schema shared by both builds (auto-loaded by the db container)
  db/02-hardened.sql  # hardened-only schema changes (promo UNIQUE constraint, refresh-token expiry, balance CHECK)
  docs/           # 01-scope-pack.pdf ... 06-viva-prep-guide.pdf (full list below)
  demo/           # live_demo.sh (scripted vulnerable-vs-hardened demonstration), README.md, sample_transcript.txt
  poc/            # run.sh / evidence.txt (vulnerable); verify.js + run_hardened.sh / evidence_hardened.txt, v14_rate_limit_proof.txt (hardened)
  backend-hardened/      # hardened API (FIX-Vnn tagged) - same schema and seed data as backend/
  docker-compose.hardened.yml, .env.hardened.example
  docker-compose.yml, .env.example
```

## Run locally
The two builds use different ports, so both can run at the same time:

| | Vulnerable | Hardened |
|---|---|---|
| API | http://localhost:4000 | http://localhost:4100 |
| UI (Docker) | http://localhost:5174 | http://localhost:5173 |
| PostgreSQL (Docker, host port) | 5432 | 5433 |

The UI shows a banner with the build the connected API reports on `/health`. It talks to the hardened API (4100) by default; **Settings** switches it to the vulnerable API (4000).

Demo accounts (password `Password123!`): `admin@`, `client1@`, `client2@`, `free1@`, `free2@`, `mgr1@`, `mgr2@`, `arb1@`, `arb2@` + `trustlane.test`.

### Hardened build with Docker (recommended - the fixed, current version)
```bash
git checkout hardened
cp .env.hardened.example .env.hardened
# generate a real secret and paste it into JWT_SECRET in .env.hardened:
node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
docker compose -f docker-compose.hardened.yml up --build
# API: http://localhost:4100/health   UI: http://localhost:5173
```
Reset the database: `docker compose -f docker-compose.hardened.yml down -v` and start again.

### Hardened build without Docker (needs Node.js 20+ and a local PostgreSQL 16)
```bash
createdb -U trustlane trustlane_hardened                 # or any empty database you own
psql -U trustlane -d trustlane_hardened -f db/schema.sql
psql -U trustlane -d trustlane_hardened -f db/02-hardened.sql   # hardened-only schema changes
cd backend-hardened && npm install
export DATABASE_URL=postgres://trustlane:trustlane_dev@localhost:5432/trustlane_hardened
export JWT_SECRET=$(node -e "console.log(require('crypto').randomBytes(32).toString('hex'))")
export PORT=4100 ALLOWED_ORIGINS=http://localhost:5173
npm run seed && npm start
```
Serve the UI from the allowed origin in a second terminal: `cd frontend && npx --yes http-server -p 5173 -a 127.0.0.1` (any static server on port 5173 works), then open http://localhost:5173.
The API refuses to start if `JWT_SECRET` is missing or shorter than 32 characters.

### Vulnerable build (for comparison / grading only - do not expose)
Everything binds to `127.0.0.1`.
```bash
git checkout vulnerable
cp .env.example .env
docker compose up --build
# API: http://localhost:4000/health   UI: http://localhost:5174
```
Without Docker: load `db/schema.sql` into its own database, then `cd backend && npm install`, set `DATABASE_URL` and `JWT_SECRET=trustlane123` (the deliberate V01 weak secret), `npm run seed && npm start` (port 4000).

Reset the database: `docker compose down -v && docker compose up --build`.

### Re-run the proofs
- Vulnerable: `bash poc/run.sh` (API on 4000) writes `poc/evidence.txt`.
- Hardened, all attacks and legitimate flows: `bash poc/run_hardened.sh` writes `poc/evidence_hardened.txt`. It logs in many times, so start the API with the QA overrides listed at the top of the script (report section 7.1).
- Hardened, rate limiting (V14) at the production limits: restart the API without the overrides and run `bash poc/run_hardened.sh v14`. It writes `poc/v14_rate_limit_proof.txt`.
- `run_hardened.sh` reads `API` (default `http://localhost:4100`) and `DATABASE_URL` (default the hardened compose database on port 5433) from the environment.

### Editing the UI
`frontend/index.html` allows only its own inline `<style>` and `<script>` blocks, pinned by SHA-256 hashes in its Content-Security-Policy. After any edit to either block run `node frontend/update-csp.js`, or the browser will block the page. `node frontend/update-csp.js --check` only checks.

## Code markers
Intentional flaws are tagged `VULN-Vnn` in comments (IDs match the Scope Pack). Fixes on the `hardened` branch are tagged `FIX-Vnn`.

## Findings and live demo
All 14 planned vulnerabilities (V01-V14) are implemented and reproduced with proof-of-concept evidence in `docs/03-findings-log.pdf`, including one chained exploit (Chain A: Freelancer -> Platform Admin via V06 -> V01 -> V04). All 14 are retested against the hardened build with every attack now failing (`docs/04-phase3-draft-report.pdf` / `docs/05-final-report.pdf` Section 6, `poc/evidence_hardened.txt`).

For a live side-by-side demonstration (4 representative attacks, vulnerable then hardened), run:
```bash
bash demo/live_demo.sh     # exits non-zero if any attack does not behave as expected
```
See `demo/README.md` for prerequisites and `demo/sample_transcript.txt` for a reference run.

## Documents
`docs/01-scope-pack.pdf`, `02-attack-surface-and-threat-model.pdf`, `03-findings-log.pdf`, `04-phase3-draft-report.pdf`, `05-final-report.pdf` (submission), `06-viva-prep-guide.pdf` (internal team use).

## Ethics and integrity
Original work of the team; no public vulnerable app used as a base. Testing is limited to our own local deployments with synthetic data. AI assistance is disclosed, tool by tool and part by part, in Appendix 11.2 of the final report. See Section 7 of the Scope Pack.
