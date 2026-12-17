# TrustLane Phase 4: final package (tag v1.0-final)

Local coursework project, synthetic data only. Built from `Phase4.zip` (the previous final) and `Phase3-fixed.zip`
(the corrected hardened build). `backend/` (the vulnerable build) is unchanged: it is byte-identical to the
original. Verification ran on a fresh PostgreSQL 16 (`postgres:16` in Docker) with Node 22 on Windows, 16/12/2026.

Part 1 below lists the Phase 4 changes. Part 2 is the Phase 3 change list, carried over unchanged, because its
fixes are now part of this build.

## Test results on this package

| Test | Result |
|---|---|
| `poc/verify.js --build hardened`, fresh DB (QA rate-limit overrides) | **90/90** checks as expected, including all 14 attacks blocked, Chains A-C broken, every legitimate flow working, 20/20 wallets reconciling with the ledger (`poc/evidence_hardened.txt`) |
| `poc/verify.js --build hardened --only v14`, production limits | **3/3** (8x401 then 429; reset 10x400 then 429; forgot 5x200 then 429) (`poc/v14_rate_limit_proof.txt`) |
| `poc/verify.js --build vulnerable`, fresh DB, API on port 4000 | **59/59**: every attack still reproduces on `backend/`, including the `/jobs/abc` crash (`poc/verify_results_vulnerable.txt`) |
| `bash demo/live_demo.sh`, fresh DB | **exit 0**: 4/4 attacks succeed on vulnerable (4000), 4/4 blocked on hardened (4100) (`demo/sample_transcript.txt`) |
| `live_demo.sh` with a wrong DB password | exit 1 (`database reset failed`) |
| `live_demo.sh` with port 4100 already taken | exit 1, 4 `UNEXPECTED` lines, `DEMO FAILED` |
| Promo redeems once | API: 200/409/409, credited 1,000 once; UI: second redemption shows "Conflict (409)" |
| Non-party gets 403 | API: contract read, message, dispute, evidence, file download, refund all 403; UI: "Not allowed (403)" |
| Bad id gets 400 without crashing | 9 malformed ids (`abc`, `1.5`, `-1`, `99999999999`, ...) all 400; `/health` 200 after them and at the end |
| `node frontend/update-csp.js --check` | hashes match; no CSP violation in the browser console |
| UI, hardened API (4100), page on `localhost:5173` | banner "Hardened build"; reload keeps the session (refresh token rotated); promo once; job -> proposal -> contract -> milestone -> fund -> submit -> approve -> release ($270 after 10% fee); chat `a < b & c` shown exactly; dispute -> unassigned arbitrator 403 -> assigned arbitrator resolves (refund) -> second resolve 409 |
| UI, vulnerable API (4000) | banner "VULNERABLE build"; reload keeps the session (same refresh token); stored `<img onerror>` shown as inert text, no element created |

## Part 1: Phase 4 changes

| # | What changed | File(s) | Test |
|---|---|---|---|
| 1 | Replaced the hardened build with the Phase3-fixed version (asyncHandler + integer id validation, `requireParty` and escrow guards, refresh-token expiry, identical register response, CSP via helmet, CORS 403, promo 409, arbitrator auto-assignment, withdrawal ledger row) | `backend-hardened/` (all of `src/`, `package.json`, `package-lock.json`, `Dockerfile`) | 90/90 + 3/3 |
| 2 | Replaced the schema files: shared `db/schema.sql` (unchanged) plus the hardened-only `db/02-hardened.sql` (promo UNIQUE constraint, `refresh_tokens.expires_at`, index, balance CHECK) | `db/` | constraint `promo_redemptions_promo_user_uniq` present after a fresh load |
| 3 | Replaced the hardened PoC evidence and scripts with the Phase3-fixed versions, then re-ran them on this tree | `poc/verify.js` (new), `poc/run_hardened.sh`, `poc/evidence_hardened.txt`, `poc/v14_rate_limit_proof.txt`, `poc/evidence_hardened_docker.txt`, `poc/verify_results_vulnerable.txt`, `poc/draft_build_defects.txt` | rows above |
| 4 | Hardened compose loads `02-hardened.sql`; ports changed so both stacks can run together | `docker-compose.hardened.yml` (API 4100, DB 5433, UI 5173), `docker-compose.yml` (UI 5174), `.env.hardened.example` (`PORT=4100`, non-Docker `DATABASE_URL` example, rate-limit variables), `backend-hardened/Dockerfile` (`EXPOSE 4100`) | demo and UI tests used 4000/4100 |
| 5 | Removed the nested duplicate `trustlane-phase4-final.zip`; deleted `trustlane/.env.hardened` (it held a real-looking secret); `.gitignore` now ignores `.env*` except `!.env*.example` | `.gitignore` | `git check-ignore`: `.env`, `.env.hardened`, `.env.local` ignored; both `*.example` files tracked |
| 6 | Banner follows `/health` (`build`), no longer hard-codes "all 14 fixed": green for `hardened`, red for `vulnerable*`, neutral if unknown or unreachable | `frontend/index.html` (`checkHealth`, `#banner`) | both builds checked in the browser |
| 7 | Reload sign-out on the vulnerable build fixed in the UI: when `/auth/refresh` returns no `refreshToken`, the existing one is kept | `frontend/index.html` (`refreshSession`) | reload stays signed in on both builds |
| 8 | Default API is the hardened build on 4100; Settings has "Use hardened (4100)" / "Use vulnerable (4000)"; CSP `connect-src` allows exactly those two origins | `frontend/index.html` | switching tested |
| 9 | UI matched to the corrected API: dispute resolution sends the required `outcome` (refund/release); refund offered only from FUNDED; disputes only from FUNDED/SUBMITTED; chat shows `body` as plain text (the entity decoding of the old API format is removed); arbitrator chat note corrected | `frontend/index.html` | UI dispute flow and chat test |
| 10 | CSP hashes recomputed after the edits; new helper recomputes or checks them | `frontend/update-csp.js` (new), `frontend/index.html` CSP meta | `--check` passes; page runs with no CSP errors |
| 11 | README: port table, Docker and **non-Docker** steps for the hardened build, vulnerable steps, proof re-run steps, CSP note; fixed the `bash poc/v14_rate_limit_proof.txt` line (now `bash poc/run_hardened.sh v14`); removed the duplicated "Planned" status rows; frontend described correctly (plain HTML, not React) | `README.md`, also copied to the package root | review |
| 12 | `run_hardened.sh` has no hard-coded paths (works from any checkout via `dirname "$0"`); defaults now `API=http://localhost:4100` and the hardened compose DB on 5433, both overridable | `poc/run_hardened.sh` | used by the harness runs |
| 13 | `live_demo.sh` rewritten: exits 1 on any unexpected result, failed DB reset or failed server start; no longer adds the promo constraint (loads `db/schema.sql` + `db/02-hardened.sql` for the hardened half); stops only the server PID it started (trap on exit) instead of `pkill`; vulnerable on 4000, hardened on 4100; Node instead of python3/psql; temp files via `mktemp` | `demo/live_demo.sh`, `demo/README.md`, `demo/sample_transcript.txt` (regenerated) | exit 0 / exit 1 rows above |
| 14 | Final report rewritten from the verified Phase 3 text: one tag name (`v1.0-final`); architecture diagram (2.1); severity scheme and ratings (4.1); Chains B and C results (5, 6.4); Phase 4 frontend section (6.5: plain HTML vs React and why, token storage, one UI for both builds, why V08/V10 are shown via API PoCs, UI verification); complete residual-risk list R1-R18 with severities (7.5); signed contribution statement with names and reg. nos. (11.1); specific AI-use appendix (11.2); live-demo excerpt and checklist | `docs/05-final-report.pdf`, `TrustLane_Final_Report.pdf` (source `TrustLane_Final_Report_source.html`) | claims checked against the code and the runs above |
| 15 | Viva guide rewritten: 10 questions with model answers for each of Anas, Alyan and Saad, including their reviewer areas and the frontend/CSP design, plus shared questions | `docs/06-viva-prep-guide.pdf`, `TrustLane_Viva_Prep_Guide.pdf` | answers checked against the code |
| 16 | `docs/04-phase3-draft-report.pdf` replaced with the revised Phase 3 report from Phase3-fixed | `docs/` | - |

## Decisions where the brief was ambiguous (safest option chosen)

1. **Reload sign-out on the vulnerable build** was fixed in the UI, not by changing vulnerable `/auth/refresh`, because `backend/` must not change and the non-rotating refresh token is part of V01.
2. **Ports:** vulnerable keeps 4000 (as in `.env.example` and the Phase 2 evidence); hardened moves to 4100. Docker UI ports: hardened 5173 (its `ALLOWED_ORIGINS`), vulnerable 5174. Docker DB ports: vulnerable 5432, hardened 5433. `docker-compose.yml` is not part of `backend/`, so only its UI port mapping changed.
3. **The UI defaults to the hardened API** and needs a deliberate switch to reach the vulnerable one.
4. **Message rendering:** the UI shows `body` as text and does not use `body_html`, so nothing is parsed as HTML on either build.
5. **Severity ratings** did not exist in Phase 2; the scheme in report Section 4.1 is new and rates the vulnerable build.
6. **AI-use appendix:** the tool for this work (Claude Code, Claude Opus 5.5) is named with every file it touched. The tool used in Phases 1-3 is not recorded anywhere in the inputs, so the report marks it "[team to confirm the tool name and version before submission]" instead of guessing.
7. **Contribution statement** is signed with the typed names, reg. nos. and date as requested; each member should still read it before submitting.
8. **`live_demo.sh` database:** it wipes the `public` schema of `DATABASE_URL` (default `localhost:5432/trustlane`), as the old script did; the README says so.
9. **Local test runner ports:** harness runs used API ports 4100/4000 and a Docker Postgres on 127.0.0.1:55432 with throwaway databases; nothing outside localhost was touched.

## Not changed

`backend/` (vulnerable build), `db/schema.sql`, `poc/run.sh`, `poc/evidence.txt`, `docs/01-03`.

---

# Part 2: Phase 3 corrections (carried into this build unchanged)



This revision of the Phase 3 submission fixes gaps found when the draft was reviewed against the code. Only `backend-hardened/`, the hardened schema, the hardened evidence and the report changed. `backend/` (the vulnerable build), `db/schema.sql`, `poc/run.sh` and `poc/evidence.txt` are byte-identical to the original submission (checked with `diff -r`).

**How everything was tested.** Each run starts from a fresh PostgreSQL 16 database (`postgres:16` container on 127.0.0.1). The run loads the schema, runs `npm run seed`, and starts the API with a random 64-character `JWT_SECRET`. Then `node poc/verify.js` runs the same requests against the build and asserts the expected outcome for each one. All data is synthetic and everything runs locally.

| Run | Result | Output |
|---|---|---|
| Hardened, full suite (V01–V13, Chains A–C, availability, legitimate flows, ledger reconciliation) | **90/90** checks as expected | `poc/evidence_hardened.txt` |
| Hardened, V14 with **production default** rate limits | **3/3** | `poc/v14_rate_limit_proof.txt` |
| Vulnerable, same suite (every attack must still reproduce) | **59/59** checks as expected: every attack reproduces | `poc/verify_results_vulnerable.txt` |
| Original draft hardened build (as submitted), fresh DB: confirms the defects fixed here | CORS 500, promo 200×3, non-party dispute of a RELEASED milestone 201 + refund 200, crash on `/jobs/abc` | `poc/draft_build_defects.txt` |
| Hardened, `docker compose -f docker-compose.hardened.yml up --build` (fresh volumes, Node 20 image) + full suite | **90/90** | `poc/evidence_hardened_docker.txt` |

The functional hardened run raises the rate limits through the documented environment overrides (`LOGIN_RATE_MAX` and the others), because it logs in about 40 times from one IP. This is the same trade-off as report section 7.1. V14 is proven separately against the production defaults.

---

### A. Availability: a non-numeric `:id` crashed the whole process (FIX-AVAIL)

**Problem.** On Express 4, a rejected `async` handler never reaches the error middleware. `GET /api/v1/jobs/abc` made Postgres raise `22P02`, the rejection went unhandled, and Node 22 exited. A second crash path also existed: several `catch` blocks did `res.status(e.code || 500)`. Postgres errors carry string codes such as `'23503'`, so that call threw again inside the `catch`.

| Change | File · function | Tag |
|---|---|---|
| New `asyncHandler()` wraps every async route handler and forwards errors to `next()` | `src/http.js` · `asyncHandler` | FIX-AVAIL |
| Every async handler in every router is wrapped (no unwrapped `async (req, res)` remains, checked with grep) | `src/routes/*.js` · all handlers | FIX-AVAIL |
| `:id` / `:contractId` must be a canonical positive integer ≤ 2147483647 (int4). Anything else gets **400** before any SQL runs | `src/http.js` · `parsePositiveInt`, `validateIdParam`, `validateIds` (registered with `router.param` in every router) | FIX-AVAIL |
| Error middleware: `HttpError` and body-parser 4xx keep their status. Postgres `22P02/22003/22001/22007/22008` → 400. `MulterError` → 413/400. Anything else → generic 500 with no internal detail. A JSON 404 fallback was added | `src/server.js` · error middleware | FIX-AVAIL |
| All `res.status(e.code \|\| 500)` catch blocks were removed. Handlers throw `httpError(status, msg)` and the middleware answers | `src/routes/contracts.js`, `src/routes/wallet.js` | FIX-AVAIL |
| Last-resort `process.on('unhandledRejection')` logger. Compose `restart: unless-stopped` for the API | `src/server.js`, `docker-compose.hardened.yml` | FIX-AVAIL |

**Test.** 9 malformed ids (`/jobs/abc`, `/contracts/abc`, `/users/abc`, `/jobs/1.5`, `/jobs/-1`, `/jobs/99999999999`, `/files/abc/meta`, `/disputes/abc/evidence`, `/agencies/abc/wallet`) each return **400**. `/health` returns 200 afterwards and again at the end of the run. On the vulnerable build the same request still kills the process (`ECONNRESET`).

### B. V13 promo fix was claimed but not shipped (FIX-V13)

| Change | File · function | Tag |
|---|---|---|
| `UNIQUE (promo_id, user_id)` constraint `promo_redemptions_promo_user_uniq` | `db/02-hardened.sql` (new, hardened only) | FIX-V13 |
| Redemption row, wallet credit and ledger row are written in **one transaction**. Unique violation `23505` → **409** and nothing is credited. Non-string code → 400 | `src/routes/wallet.js` · `POST /promo/redeem` | FIX-V13 |

**Test (fresh install).** The same code redeemed 3 times by one user gives **200, 409, 409** and credits exactly 1000. 6 *concurrent* redemptions give one 200 and five 409s, crediting 1000. On the vulnerable build: 200, 200, 200 and 6/6 concurrent succeed.

### C. Escrow money could still be created (FIX-V12, FIX-V03)

**Problem.** A RELEASED milestone could be disputed (anyone, any state) and then refunded (any client, any contract). The freelancer kept the payout and the client was refunded as well.

| Change | File · function | Tag |
|---|---|---|
| Dispute: caller must be the contract's client or freelancer (`requireParty`). Allowed only from **FUNDED or SUBMITTED**, checked under `SELECT … FOR UPDATE`. DRAFT/APPROVED/RELEASED/REFUNDED/DISPUTED → **409**. `reason` is required | `src/routes/disputes.js` · `POST /milestones/:id/dispute` | FIX-V12, FIX-V03 |
| Refund: only **this contract's client** (`requireParty … side:'client'`, 403 otherwise). Only from **FUNDED** (undelivered escrow). SUBMITTED/DISPUTED → 409 "open or wait for a dispute resolution". RELEASED/REFUNDED → 409 | `src/routes/contracts.js` · `POST /milestones/:id/refund` | FIX-V12, FIX-V03 |
| Arbitrator resolution settles escrow exactly once: `outcome: 'refund' \| 'release'` (required). Dispute must be OPEN and milestone DISPUTED, both locked. A second resolve → 409 | `src/routes/disputes.js` · `POST /:id/resolve` | FIX-V12, FIX-V05 |
| Shared money movers write exactly one ledger row and a terminal state. Used by release, refund and resolve | `src/escrow.js` · `releaseToFreelancer`, `refundToClient` (new) | FIX-V12 |
| Submit/approve are atomic conditional `UPDATE … WHERE state = …` (no check-then-write window) | `src/routes/contracts.js` · `POST /milestones/:id/submit`, `/approve` | FIX-V12 |
| DB guard: `CHECK (balance_cents >= 0)` on wallets | `db/02-hardened.sql` | FIX-V12 |

**Test.** **8-way concurrent release → exactly 1 success** (the other 7 get 409). The freelancer is credited 72 000 once. Disputing the RELEASED milestone → 409. Refunding it → 409 (client +0). Client self-refund of SUBMITTED work → 409. Client refund of own FUNDED milestone → 200. Arbitrator refund → +6000 once, second resolve → 409, client refund afterwards → 409. Two concurrent accepts of one proposal → 201 + 409. On the vulnerable build: 8/8 releases succeed (576 000 credited), dispute → 201 and refund → 200 (+80 000).

### D. Missing party checks (FIX-V03)

| Change | File · function | Tag |
|---|---|---|
| One shared helper: loads the contract from a contract, milestone or dispute id and checks that the caller is its client/freelancer (optionally a specific side, optionally extra roles). 404 if missing, 403 if not a party. Supports row locks inside a transaction | `src/access.js` · `requireParty` (new) | FIX-V03 |
| Used on **message POST**, **dispute POST**, **evidence POST** and **refund** (none had a check), and also on contract GET, milestone create/fund/submit/approve/release, file upload/meta/download and message GET (replacing the copied inline checks) | `src/routes/messages.js`, `disputes.js`, `contracts.js`, `files.js` | FIX-V03 |

**Test.** As a non-party, Freelancer2 gets **403** on: contract read, message POST, evidence POST, dispute POST and file download. Client2 gets **403** refunding Client1's milestone. The parties still get 201 for messages and evidence, and 200 for download, refund and dispute. On the vulnerable build every one of those non-party calls succeeds.

### E. Smaller gaps

| ID | Change | File · function | Tag | Test result |
|---|---|---|---|---|
| V01 | `refresh_tokens.expires_at` column. Every insert sets `now() + JWT_REFRESH_TTL`, parsed at startup (`30d`, `12h`…; an invalid value stops startup). `/auth/refresh` revokes with one conditional `UPDATE … WHERE revoked=false AND expires_at > now()`, so it also enforces single use under concurrency | `db/02-hardened.sql`; `src/config.js` · `ttlSeconds`; `src/routes/auth.js` · `storeRefresh`, `POST /refresh` | FIX-V01 | Row carries +30 days. Reuse → 401. Back-dated past expiry → 401 |
| V02 | Register returns the **same 201 body** for new and existing emails and always runs bcrypt. Duplicates use `ON CONFLICT DO NOTHING`. Login compares against a pre-computed `DUMMY_HASH` for unknown emails. The comment that claimed identical responses now matches the code | `src/routes/auth.js` · `POST /register`, `POST /login`, `DUMMY_HASH` | FIX-V02 | Register bodies identical. Login messages identical. Timing ratio unknown/known **1.01** in the final capture, 0.86–1.01 across runs (vulnerable: 0.03) |
| V08 | `helmet` with a deny-all CSP (`default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'`) plus nosniff, HSTS and the other defaults | `src/server.js` · helmet middleware; `package.json` (+`helmet`) | FIX-V08 | CSP and nosniff present on every response |
| V08 | Messages: markup stripped, then the text is decoded back to raw characters and **stored raw**. Encoding happens on output: `body` is plain text (render with textContent) and `body_html` is an HTML-escaped copy | `src/routes/messages.js` · `stripMarkup`, `encodeHtml`, `present` | FIX-V08 | `<img onerror>hi` stored as `hi`. `5 < 7 && 9 > 3, "Tom & Jerry" it's` round-trips exactly |
| V10 | A disallowed Origin raises `httpError(403)` instead of `new Error()` (which became 500), for both requests and preflights | `src/server.js` · cors `origin` callback | FIX-V10 | evil.example → **403**, no ACAO header. Preflight → 403. localhost:5173 → 200 |
| M7 | New disputes get an arbitrator automatically (fewest OPEN disputes, then lowest id). Admin endpoint to (re)assign one, which accepts arbitrator accounts only | `src/routes/disputes.js` · `POST /milestones/:id/dispute`; `src/routes/admin.js` · `PATCH /admin/disputes/:id/arbitrator` (new) | FIX-M7 | `arbitrator_id` = 9 (not null). Assigned arbitrator reads and resolves. Other arbitrator → 403. Admin reassign → 200. Non-arbitrator target → 400. Non-admin → 403 |
| Ledger | Withdrawal writes a `WITHDRAWAL` ledger row (negative amount, `ref withdrawal:<id>`) in the same transaction | `src/routes/wallet.js` · `POST /withdrawals` | FIX-LEDGER | Row present. **All 20 wallets reconcile** (balance change = SUM(ledger)). Vulnerable: 4 wallets do not |
| V14 | `/auth/reset` is rate-limited (10 / 15 min / IP, `RESET_RATE_MAX`). Register is limited too (20 / h, `REGISTER_RATE_MAX`) because it now always runs bcrypt | `src/ratelimit.js` · `resetLimiter`, `registerLimiter`; `src/routes/auth.js` · `POST /reset`, `POST /register` | FIX-V14 | Login 8×401 then 429. Reset 10×400 then 429. Forgot 5×200 then 429 |

### Additional fixes found during the review (same rules, all hardened-only)

| Change | File · function | Tag |
|---|---|---|
| Any arbitrator could read any contract's chat. Now only an arbitrator assigned to a dispute on that contract can (admins and parties are unchanged) | `src/routes/messages.js` · `GET /:contractId/messages` | FIX-V05 |
| Upload responses no longer expose the server-side `stored_path`. Oversized upload → 413 instead of 500. Download sets the stored MIME type | `src/routes/files.js` · `publicMeta`, handlers; `src/server.js` | FIX-V11 |
| Proposal on a missing job → 404 (was a raw FK error → 500). Proposals only on OPEN jobs (409 otherwise) | `src/routes/jobs.js` · `POST /:id/proposals` | FIX-AVAIL |
| Agency, its wallet and the creator's update are created in one transaction. Duplicate name → 409 (was 500) | `src/routes/agencies.js` · `POST /` | FIX-AVAIL |
| Transfer: `toUserId` ≤ int4 max, self-transfer refused, both wallets locked in id order (no deadlock), and the ledger records the `from:` side | `src/routes/wallet.js` · `POST /transfer` | FIX-V13 |
| Type checks on `email`/`password`/`token`/`code` bodies, so non-strings never reach SQL | `src/routes/auth.js`, `wallet.js` | FIX-AVAIL |
| Compose loads `db/02-hardened.sql`. The comment that pointed to the non-existent `docs/04-hardening-changes.pdf` now points to this file | `docker-compose.hardened.yml` | — |
| Rate-limit variables documented. `.env.hardened` added to `.gitignore` (it holds the secret) | `.env.hardened.example`, `.gitignore` | — |
| README: the hardened build without Docker needs `db/02-hardened.sql`. Duplicate "Phase 3 … Planned" status row removed | `README.md` | — |
| New regression harness for both builds. `run_hardened.sh` (hardcoded `/home/claude` paths, 5-way race, no Chains B/C) is now a wrapper around it | `poc/verify.js` (new), `poc/run_hardened.sh` | — |

### Chains on the fixed build

| Chain | Vulnerable build | Fixed hardened build (where it breaks) |
|---|---|---|
| A: Freelancer → Admin (V06→V01→V04) | completes | Step 1: `PATCH /me {role}` → 400. Steps 2–3 tried anyway: token has no role claim, admin routes → 403 |
| B: stored XSS → stolen arbitrator token → evidence/resolution (V08→V01→V05) | completes (payload stored and delivered to Arbitrator2, evidence read, dispute resolved) | Step 1: markup stripped (`please review` stored) and CSP `default-src 'none'`. Step 2: unassigned arbitrator cannot open the chat (403, payload never delivered). Steps 3–4 with the token replayed: evidence 403, resolve 403 |
| C: promo stacking → fund own milestone → race → dispute/refund → withdraw (V13→V12) | completes: attacker turns 0 into **24 600** cents (3 promos, 8/8 releases, refund after release) | Step 1: promo 200/409/409 (1000 only). Step 2: funding the 3000 milestone → 402. Steps 3–5 tried with a 1000 milestone: 1/8 releases, dispute 409, refund 409. Attacker total **900** (one legitimate promo minus fee). Ledger reconciles |

### Decisions where the brief was ambiguous (safest option chosen)

1. **Schema location.** `db/schema.sql` is mounted by *both* compose files. Adding the UNIQUE constraint there would silently "fix" V13 on the vulnerable build too and break the before/after comparison. The hardened schema changes therefore live in a new `db/02-hardened.sql`, loaded only by `docker-compose.hardened.yml`. `db/schema.sql` is unchanged.
2. **Refund policy.** "Only the client, or an arbitrator's resolution, may refund." The client may refund only **FUNDED** (undelivered) escrow. Once work is SUBMITTED or the milestone is DISPUTED, money leaves escrow only through approve+release or the assigned arbitrator's resolution. Phase 3 let the client self-refund SUBMITTED and DISPUTED milestones, which bypasses arbitration.
3. **Resolve now moves money.** It requires `outcome` (`refund` or `release`). Otherwise disputed escrow would be stuck forever. This changes the resolve API (previously `resolution` text only).
4. **Arbitrator assignment.** Automatic (least-loaded) at creation, plus the admin endpoint. If no arbitrator account exists, the dispute is created unassigned and an admin assigns one.
5. **Evidence and messages are parties-only on write.** The assigned arbitrator and admins can read but not post into a contract chat or add evidence. Evidence on a RESOLVED dispute → 409.
6. **Message text.** A literal entity typed by a user (e.g. `&amp;`) is stored as the character it represents (`&`). Text that looks like a tag (`a<b>c`) loses the "tag". Both follow from stripping markup before storage, as the brief asked.
7. **Register response.** It no longer returns the new user row. Clients must log in to learn the user id. This is needed for an identical response.
8. **Stricter validation.** A dispute `reason` and an evidence `note` are now required. `creditedCents` is returned as a number instead of a string.
9. **Vulnerable build config.** It was run with `JWT_SECRET=trustlane123`, as its own `.env.example` documents. The hardened build used a random 64-hex secret.
10. **Chain B token theft is simulated.** curl cannot execute script, so step 3 replays Arbitrator2's bearer token directly. This is the strongest case for the attacker, and it still fails.
11. **Harness writes to the DB once.** The V01 expiry test back-dates one refresh-token row of a throwaway account to simulate 30 days passing. All other checks go through the API.
12. **Existing behaviour kept.** Creating an agency still bumps the creator's `token_version`, so they must log in again.
13. **AI-use disclosure.** The appendix names the tool used for this revision and leaves a placeholder for the tool(s) the team used for the original scaffold and draft, which are not known here.

### Docker Compose check
`docker compose -f docker-compose.hardened.yml up --build` was run on fresh volumes with a generated `.env.hardened` (random secret plus the QA rate-limit overrides). The db container loaded `01-schema.sql` and `02-hardened.sql` (both constraints confirmed in `pg_constraint`), the API container seeded and started on Node 20, and the full suite gave 90/90 (`poc/evidence_hardened_docker.txt`). Afterwards the stack was removed with `down -v` and the temporary `.env.hardened` was deleted. This closes the "containerised run not verified" limitation from the draft (report 9.1).
