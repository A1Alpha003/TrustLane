# TrustLane - Live Demonstration Guide (Phase 4)

## What this does
`live_demo.sh` runs 4 representative attacks end-to-end against the **vulnerable** build,
then runs the **identical** 4 attacks against the **hardened** build, printing a clear
`EXPLOIT SUCCEEDED` or `BLOCKED` verdict after each one. It is meant to be run live in
front of the examiner - no manual steps, no copy-pasting between terminals.

The 4 attacks were chosen to be fast and visually unambiguous for a live audience:
1. **V07 SQL injection** - dumps the entire `users` table (emails + bcrypt hashes) through the job-search endpoint.
2. **V03 BOLA** - an uninvolved Freelancer reads a private contract's financial details.
3. **V12 escrow race condition** - 5 simultaneous release requests on one milestone; the clearest "money being duplicated" moment.
4. **Chain A** - a Freelancer account becomes full Platform Admin in 3 requests.

All 14 vulnerabilities are not re-demonstrated live for time; the complete set is documented
with evidence in `docs/03-findings-log.pdf` (vulnerable) and `docs/05-final-report.pdf`
Section 6 (hardened retest of all 14), and can be re-run with `poc/run.sh` / `poc/run_hardened.sh`
if the examiner wants to see any specific one of the other 10.

## Prerequisites
- PostgreSQL 16 running locally, with a database the script is allowed to wipe. Default:
  `postgres://trustlane:trustlane_dev@localhost:5432/trustlane`; override with `DATABASE_URL=...`.
- Node.js 20+, with `npm install` already run in both `backend/` and `backend-hardened/`
  (the script also uses the `pg` module from `backend-hardened/` to reset the database).
- `curl`. Nothing else: JSON is parsed with Node, not Python.
- Ports: the vulnerable API runs on 4000 and the hardened API on 4100 (`VULN_PORT` / `HARD_PORT` to change).

## Running it
```bash
cd TrustLane            # repo root
bash demo/live_demo.sh
echo $?                 # 0 = every attack behaved as expected, 1 = something did not
```
Takes about 30-45 seconds end-to-end. Before each half the script drops and recreates the database's
`public` schema and reseeds it, so it can be re-run any number of times. The vulnerable half loads
`db/schema.sql`; the hardened half loads `db/schema.sql` plus `db/02-hardened.sql`, which is where the
promo-code UNIQUE constraint comes from. The script does not add any constraint itself.

The script starts each API itself and stops only the server process it started.

## What the examiner will see
- Part 1 (vulnerable): all 4 attacks print `EXPLOIT SUCCEEDED` with the actual leaked data,
  forged response, or duplicated balance shown inline.
- Part 2 (hardened): the exact same 4 requests print `BLOCKED` with the real HTTP error the
  hardened server now returns (403, 400, or the race correctly reducing to exactly one payout).

A full sample transcript from our own dry run is saved in `demo/sample_transcript.txt` in case
a live run is not possible during grading (network/environment issue) - the examiner can compare
a live re-run against this reference output.

## If something goes wrong live
- Any check that does not give the expected result prints an `UNEXPECTED` line, and the script ends with
  `DEMO FAILED` and exit code 1.
- `API in backend did not start` usually means something else is already listening on port 4000 or 4100.
  Stop that process, or pick other ports with `VULN_PORT=` / `HARD_PORT=`.
- The script always resets its own database at the start of each half, so a failed run
  can simply be re-run from scratch with no manual cleanup needed.
