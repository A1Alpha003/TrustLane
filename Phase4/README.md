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
| Saad Bin Arif | 231310 | React frontend, file module, messaging, Docker, API tests |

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
| 4 Final | `v1.0-final` | **This commit**: final report, live demo script, individual viva prep guide |
| 3 Hardened build + draft report | `v0.3-hardened` | Planned |
| 4 Final | `v1.0-final` | Planned |

## Structure
```
trustlane/
  backend/        # Node.js 20 + Express API (/api/v1): src/routes, src/middleware, src/seed.js
  frontend/       # Minimal static UI for Phase 1 (React/Vite SPA planned for Phase 2)
  db/schema.sql   # PostgreSQL schema (auto-loaded by the db container)
  docs/           # 01-scope-pack.pdf ... 06-viva-prep-guide.pdf (full list below)
  demo/           # live_demo.sh (scripted vulnerable-vs-hardened demonstration), README.md, sample_transcript.txt
  poc/            # run.sh / evidence.txt (vulnerable), run_hardened.sh / evidence_hardened.txt (hardened), v14_rate_limit_proof.txt
  backend-hardened/      # hardened API (FIX-Vnn tagged) - same schema and seed data as backend/
  docker-compose.hardened.yml, .env.hardened.example
  docker-compose.yml, .env.example
```

## Run locally
### Hardened build (recommended - this is the fixed, current version)
```bash
git checkout hardened
cp .env.hardened.example .env.hardened
# generate a real secret and paste it into .env.hardened:
node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
docker compose -f docker-compose.hardened.yml up --build
```
Demo accounts are the same as below. Re-run the proofs: `bash poc/run_hardened.sh` (expects every Phase 2 attack to fail) and `bash poc/v14_rate_limit_proof.txt` reference for the isolated rate-limit test.

### Vulnerable build (for comparison / grading only - do not expose)
Requires Docker and Docker Compose. Everything binds to `127.0.0.1`.
```bash
git clone https://github.com/A1Alpha003/TrustLane.git
cd TrustLane
git checkout vulnerable
cp .env.example .env
docker compose up --build
# API:  http://localhost:4000/health
# UI:   http://localhost:5173
```
The API container seeds synthetic data on first start. Demo accounts (password `Password123!`):
`admin@`, `client1@`, `client2@`, `free1@`, `free2@`, `mgr1@`, `mgr2@`, `arb1@` + `trustlane.test`.

Reset the database: `docker compose down -v && docker compose up --build`.

Run without Docker (needs a local PostgreSQL 16): load `db/schema.sql`, set `DATABASE_URL`, then `cd backend && npm install && npm run seed && npm start`.

## Code markers
Intentional flaws are tagged `VULN-Vnn` in comments (IDs match the Scope Pack). Fixes on the `hardened` branch are tagged `FIX-Vnn`.

## Findings and live demo
All 14 planned vulnerabilities (V01-V14) are implemented and reproduced with proof-of-concept evidence in `docs/03-findings-log.pdf`, including one chained exploit (Chain A: Freelancer -> Platform Admin via V06 -> V01 -> V04). All 14 are retested against the hardened build with every attack now failing (`docs/04-phase3-draft-report.pdf` / `docs/05-final-report.pdf` Section 6, `poc/evidence_hardened.txt`).

For a live side-by-side demonstration (4 representative attacks, vulnerable then hardened), run:
```bash
bash demo/live_demo.sh
```
See `demo/README.md` for prerequisites and `demo/sample_transcript.txt` for a reference run.

## Documents
`docs/01-scope-pack.pdf`, `02-attack-surface-and-threat-model.pdf`, `03-findings-log.pdf`, `04-phase3-draft-report.pdf`, `05-final-report.pdf` (submission), `06-viva-prep-guide.pdf` (internal team use).

## Ethics and integrity
Original work of the team; no public vulnerable app used as a base. Testing is limited to our own local deployments with synthetic data. AI assistance used for the Phase 1 scaffold is disclosed in the final report. See Section 7 of the Scope Pack.
