# Audit of CanteenCard

## Group

| Name | GitHub login | Role | Student ID |
|---|---|---|---|
| Xu Zheming (Jim) | `jim849` | A | 2023901704 |
| Xu Jiexiang (Kane) | `KaneXu2005` | B | 2023901702 |
| Chen Yuchen (Enzo) | `chenyuchen976` | C | 2023905940 |

## Findings

| # | Flaw | Where (file and function, or URL) | How to attack (exact steps or command) | What the attacker gets | Severity | Fixed? (commit) |
|---|---|---|---|---|---|---|

## Code review and fixes

The entries below record code review observations, their expected impact, and
the associated fixes.

### A — Authentication and authorization

| # | Review item | Where | Impact or change | Provisional severity | Fix on `main` |
|---|---|---|---|---|---|
| A1 | Unsalted MD5 password storage | `web/app.py`, `verify_password()`; `db/init.sql` | Exposure of the password table enabled inexpensive offline guessing and revealed which accounts shared a password. Scrypt protects new passwords and legacy accounts migrate during startup and login. | High | `89a53d5` |
| A2 | Predictable session signing and trusted client-side role claims | `web/app.py`, `signing_key()`, `lookup_session()`, `login_required()`; Compose configuration | An impersonated browser session could reach protected functions with the claimed role. The fix generates strong signing keys, stores sessions in PostgreSQL, resolves identity and role from the database, and revokes sessions on logout. | Critical | `5ee8563` |
| A3 | Weak JWT signing key and missing token expiration | `web/app.py`, `verify_jwt()` and `current_identity()` | The original verifier checked the HS256 signature using a predictable default signing key and lacked an expiration check. The fix uses stronger key material, requires expiration, and checks that the token belongs to an active session. | High | `7c070af` |
| A4 | Missing cashier role check on the browser top-up route | `web/app.py`, `topup()`, `POST /topup` | A signed-in student could perform a cashier operation and alter a card balance. The route now requires the cashier role. | High | `5027f2b` |
| A5 | Unvalidated role on account creation | `web/app.py`, `admin_users()`, `POST /admin/users` | A caller who already had administrator privileges could create an account with an unsupported role, putting it outside the expected authorization and navigation rules. The handler now allows only the three defined roles. | Low | `5027f2b` |
| A6 | Missing CSRF protection on browser actions | `web/app.py`, `require_form_csrf()`, `logout()`, `api_topup()` and other session-based POST handlers; form templates | A browser acting with the victim's session could submit unwanted state changes within the victim's permissions. Protected forms and session-authenticated JSON requests now require a CSRF token. Logout requires POST. | High | `32817a4` |
| A7 | Unlimited login attempts | `web/app.py`, `login()`, `reserve_login_attempt()` | Repeated password guesses could be submitted without any application-level delay. The fix limits attempts per client address in the running process and returns `429` with `Retry-After`. | Medium | `8ef4f11` |

### B — Transactions, balances and receipt access

| # | Review item | Where | Impact or change | Provisional severity | Fix on `main` |
|---|---|---|---|---|---|
| B1 | Monetary amount validation | `web/app.py`, `parse_amount()` and its transfer and top-up callers | Require a finite, positive amount represented exactly in cents and within the database range. |  | `af039c7` |
| B2 | JSON top-up input and numeric precision | `web/app.py`, `api_topup()` (`POST /api/topup`) | Require a JSON object and decode numbers directly as Decimal so the submitted amount retains its decimal precision. |  | `4ee0eeb` |
| B3 | Transfer updates and ledger atomicity | `web/app.py`, `transfer()` (`POST /transfer`) and `write_transaction()` | Commit the debit, credit and transfer record together so an error rolls back all three writes. |  | `98f802f` |
| B4 | Available funds and concurrent transfers | `web/app.py`, `transfer()` (`POST /transfer`) | Check the sender's available balance while the account rows are locked and refuse transfers that would overdraw it. |  | `19d3174` |
| B5 | Top-up balance and receipt atomicity | `web/app.py`, `credit_card()`, `topup()` and `api_topup()` | Use one transaction for the balance credit and its receipt on both top-up routes. |  | `5ca75c8` |
| B6 | Consistent wallet balance and history | `web/app.py`, `wallet()` (`GET /wallet`) | Read the balance and history in one query so both use the same database snapshot. |  | `217dfca` |
| B7 | Missing receipt ownership check | `web/app.py`, `api_receipt()` (`GET /api/receipt/<int:receipt_id>`) | Check the authenticated identity against the transaction's sender or recipient before returning a receipt. |  | `572b1e1` |

### C — Input handling, administration and deployment

| # | Review item | Where | Impact or change | Provisional severity | Fix on `main` |
|---|---|---|---|---|---|
| C1 | SQL injection in student search | `web/app.py`, `search()`, `GET /search` | A signed-in caller could alter the search query beyond the intended student lookup and potentially expose database data. The fix binds the search input as a parameter and treats wildcard characters literally. | High | `6bf2cd8` |
| C2 | Stored cross-site scripting in wallet messages | `web/templates/wallet.html`, transaction history | A stored message could run script in another student's wallet session, exposing wallet data or triggering actions as that student. The template now escapes transaction messages. | High | `cc5c0f5` |
| C3 | Shell invocation and missing file containment in export metadata | `web/app.py`, `admin_export_info()`, `POST /admin/export-info` | An administrator-controlled filename could affect a shell command or reach file metadata outside the export directory. The route now uses filesystem metadata directly and requires a resolved regular file inside the export directory. | High | `4768bd8` |
| C4 | Development debugger enabled | `web/app.py`, application startup | An unhandled request failure could expose a detailed traceback and interactive debugger to clients who could reach the app, increasing the impact of a server error. The application starts with debugging disabled. | High | `98619e6` |
| C5 | Database diagnostics disclosed by the health endpoint | `web/app.py`, `healthz()`, `GET /healthz` | A caller could obtain internal connection details from database error responses. The service now logs the exception internally and returns a generic failure. | Low | `98619e6` |
| C6 | Web and database ports published on all interfaces | `docker-compose.yml`, `web.ports` and `db.ports` | Hosts that could reach the machine could connect to services intended for a local lab. Both published ports now bind to loopback. | Medium | `d62762d` |
| C7 | Web container ran as root with default privileges | `web/Dockerfile`; `docker-compose.yml`, web service options | Compromise of the web process would expose a more privileged container account. The process now uses a non-root identity with all capabilities dropped and privilege escalation disabled. | Medium | `d62762d` |
| C8 | Shared database administrator credential used by the app | `docker-compose.yml`; `db/start.sh`; `db/setup.sh`; `web/app.py`, `get_db()` | Exposure of the application connection credential could grant PostgreSQL administrator privileges. Provisioning now creates a separate app login with a generated password and disables password authentication for the maintenance role. | High | `7f222e0` |
| C9 | Sensitive local configuration retained in Git history | Historical `.env`, introduced at `4b89c81`; `.gitignore` | Prior revisions retain configuration fields for database and administrator credentials. Removing the file from the current tree leaves earlier revisions readable. | High | Partial. `fbf6815` stopped tracking the file. `7f222e0` retired the old Compose maintenance password in provisioned databases. Historical references remain, and the status of other deployments was not verified. |

The admin log-count route was also reviewed. It invokes `grep` as an argument list with an end-of-options marker and a ten-second timeout. A normal admin log count passed. The handler ignores the subprocess exit status and does not catch timeouts, so a failed search can be reported as a zero count or a server error. This behavior was identified by code review and remains open.

## Independent defensive verification

The A and C checks below were recorded on 14 December 2026 against `572b1e1`
in an isolated Docker Compose project. The B checks summarize a separate
automated integration run against the same revision. In that run, Alice logged in and
showed EUR 20.00 in a fresh database. An upgrade kept the existing balances
and all 25 transactions.

| Findings | Check on the fixed revision | Result |
|---|---|---|
| A1 | Migrate a dedicated legacy password fixture, then log in normally | Startup wrapped the legacy hash with scrypt. Successful login replaced it with a direct scrypt hash. |
| A2, A3 | Read a fixture's receipt with an active Bearer token, check expiration, then sign out | Active token returned `200`. Expired and revoked tokens returned `401`. The browser session lost access to the wallet after logout. |
| A4, A5 | Check student access to both top-up routes and submit an unsupported role through the admin form | Student form redirected to login, JSON returned `401`, and the target balance stayed €21.25. The invalid role created zero accounts. |
| A6 | Submit a session transfer and JSON top-up with and without CSRF protection | Both missing-token requests returned `400`. Only the approved cashier request credited the fixture, from €21.25 to €22.25. GET logout preserved the session until a CSRF-protected POST. |
| A7 | Check the configured login attempt boundary using a synthetic client address | Ten reservations succeeded. The next request returned `429` with a positive `Retry-After`. |
| C1, C2 | Search for a test student and check literal wildcard handling. Render a harmless markup message in a fixture wallet | Exact search matched. The underscore and percent were treated as literal characters. The wallet displayed escaped markup. |
| C3 | Request metadata for an existing fixture export and for a missing export as the test admin | Existing file metadata returned. The missing file got a generic response. File containment and the absence of a shell call were reviewed in code. |
| C4, C5 | Inspect the debugger flag, check normal health and inject a database connection failure in the test process | Debugging is disabled in the entry point. Healthy health returned `ok`. Failure returned HTTP `500` with `db unavailable` and a private log call. |
| C6, C7, C8 | Inspect published bindings, Linux process privileges, app role grants and the maintenance role's password state | Ports bound to `127.0.0.1:8081` and `127.0.0.1:5433`. UID was `10001` with zero effective capabilities and `NoNewPrivs=1`. The app role lacked superuser, database creation, role creation and public schema creation privileges. The maintenance role had no network password. |
| C9 | Inspect the historical and current tree entries for `.env` | Present in `4b89c81` and absent from the current tree. The historical entry remains reachable. |

| B1 | Check legal cents and invalid values at the amount parser | Valid positive cents passed. Nonfinite, nonpositive, excessive and fractional-cent values were rejected. |
| B2 | Compare a normal numeric JSON top-up and a request with an invalid JSON structure | The decimal amount was preserved. The invalid structure returned HTTP `400`. |
| B3 | Check a normal transfer and simulate a failure while recording it | Successful transfer updated both balances and wrote one record. The simulated failure rolled back both balance changes. |
| B4 | Run concurrent transfers using dedicated local test accounts | One transfer succeeded and one was refused for insufficient funds. Total funds and recorded transactions matched. |
| B5 | Verify the form and API top-ups, then simulate a ledger failure | Normal credits had matching receipts. A simulated failure returned HTTP `503` and left the balance and ledger unchanged. |
| B6 | Read a wallet with no transaction history and inspect the query | The wallet rendered the balance and empty history. It used one balance-and-history query. |
| B7 | Check known participants and a separate test account with browser and Bearer authentication | Both participants received HTTP `200`. The unrelated account received `404`. An anonymous request received `401`. |

### A regression evidence captured on 15 December 2026

At 12:21 CET, Codex ran the automated checks for A1 through A7 against
`3d0a9e2` in an isolated Docker Compose project with a fresh test database.
All seven checks passed, and Alice logged in and saw EUR 20.00. The local
capture `CanteenCard_A_Regression_2026-12-15.txt` records each check's result
and fix commit. The tested `web/app.py` matched the working tree by SHA-256.

### First-hand regression records for A1–A7

Xu Zheming ran the following checks on his local Docker Compose instance on
15 December 2026. All checks used the fixed revision `3d0a9e2`.

| Check | Test performed | Observed result | Fix commit |
|---|---|---|---|
| A1 | Signed in as Alice and used a read-only database query to display the storage scheme of Alice's password. | Alice's student wallet showed EUR 20.00, and the query reported `scrypt`. | `89a53d5` |
| A2 | Signed out using the wallet's Log out button, then opened `/wallet` again while signed out. | The logout returned to the login form. Opening `/wallet` redirected to `/login`. | `5ee8563` |
| A3 | Requested Alice's receipt #9 with the same Bearer token before and after signing out. | The request returned HTTP `200` before logout and HTTP `401` afterward. The check confirms revocation on logout. | `7c070af` |
| A4 | Called the browser top-up handler in a local test context with a simulated student identity and mocked the credit function. | The handler returned HTTP `302` to `/login` and made zero calls to the credit function. | `5027f2b` |
| A5 | Called the user creation handler in a simulated administrator context with a valid test CSRF token and an unsupported role. Database calls were mocked. | The handler displayed `Unknown user role.`, redirected to `/admin` with HTTP `302`, and made zero database calls. | `5027f2b` |
| A6 | Ran the form CSRF validator with no submitted token and again with a token matching the test session. | The missing-token check returned HTTP `400`. The matching token was accepted. | `32817a4` |
| A7 | Checked the rate limit in a local test process using a simulated source and clock. | The first 10 attempts were permitted. The next login check returned HTTP `429` with `Retry-After: 60`. A new attempt was permitted after the simulated window elapsed. | `8ef4f11` |

#### Optional screenshot index

The original screenshots are kept in the local `output/audit/` directory.

| Check | Local screenshots |
|---|---|
| A1 | `A1-Alice-Wallet.png`, `A1-Password-Storage-Scheme.png` |
| A2 | `A2-Login-Page-After-Logout.png`, `A2-Wallet-Redirect-To-Login.png` |
| A3 | `A3-Bearer-Receipt-Before-After-Logout.png` |
| A4 | `A4-Student-TopUp-Role-Check.png` |
| A5 | `A5-Unsupported-Role-Rejected.png` |
| A6 | `A6-CSRF-Form-Validation.png` |
| A7 | `A7-Login-Rate-Limit.png` |

## The most severe flaw

The highest-impact issue identified during code review was the original browser session design. Predictable signing credentials and trust in client-side role claims put every privileged browser action at risk. The fix uses strong signing keys and resolves the caller's identity and role from a revocable server-side session on each request.
