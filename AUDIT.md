# Audit of CanteenCard

## Group

| Name | GitHub login |
|---|---|
| Xu Zheming (Jim) | `jim849` |
| Chen Yuchen (Enzo) | Pending confirmation |
| Xu Jiexiang (Kane) | `KaneXu2005` |

## Findings

These are the A and C findings. The fixed revision `572b1e1` was checked on 14 December 2026 in an isolated Docker Compose project with dedicated fixtures. The findings describe impact established by reading the earlier code. The regression results below describe the fixed version. Team members' personal reproduction records are pending.

### A — Authentication and authorization

| # | Flaw | Where | Personal evidence | Impact | Severity | Fixed? (commit) |
|---|---|---|---|---|---|---|
| A1 | Unsalted MD5 password storage | `web/app.py`, `verify_password()`; `db/init.sql` | Pending | Exposure of the password table enabled inexpensive offline guessing and revealed which accounts shared a password. Scrypt protects new passwords and legacy accounts migrate during startup and login. | High | `89a53d5` |
| A2 | Predictable session signing and trusted client-side role claims | `web/app.py`, `signing_key()`, `lookup_session()`, `login_required()`; Compose configuration | Pending | An impersonated browser session could reach protected functions with the claimed role. The fix generates strong signing keys, stores sessions in PostgreSQL, resolves identity and role from the database, and revokes sessions on logout. | Critical | `5ee8563` |
| A3 | Bearer tokens accepted without adequate signature and lifetime checks | `web/app.py`, `verify_jwt()`, `current_identity()` | Pending | An invalid token could impersonate another account at API endpoints. The verifier now requires HS256, expiration, the expected issuer and audience, and an active session tied to the same user. | High | `7c070af` |
| A4 | Missing cashier role check on the browser top-up route | `web/app.py`, `topup()`, `POST /topup` | Pending | A signed-in student could perform a cashier operation and alter a card balance. The route now requires the cashier role. | High | `5027f2b` |
| A5 | Unvalidated role on account creation | `web/app.py`, `admin_users()`, `POST /admin/users` | Pending | A caller who already had administrator privileges could create an account with an unsupported role, putting it outside the expected authorization and navigation rules. The handler now allows only the three defined roles. | Low | `5027f2b` |
| A6 | Missing CSRF protection on browser actions | `web/app.py`, `require_form_csrf()`, `logout()`, `api_topup()` and other session-based POST handlers; form templates | Pending | A browser acting with the victim's session could submit unwanted state changes within the victim's permissions. Protected forms and session-authenticated JSON requests now require a CSRF token. Logout requires POST. | High | `32817a4` |
| A7 | Unlimited login attempts | `web/app.py`, `login()`, `reserve_login_attempt()` | Pending | Repeated password guesses could be submitted without any application-level delay. The fix limits attempts per client address in the running process and returns `429` with `Retry-After`. | Medium | `8ef4f11` |

### C — Input handling, administration and deployment

| # | Flaw | Where | Personal evidence | Impact | Severity | Fixed? (commit) |
|---|---|---|---|---|---|---|
| C1 | SQL injection in student search | `web/app.py`, `search()`, `GET /search` | Pending | A signed-in caller could alter the search query beyond the intended student lookup and potentially expose database data. The fix binds the search input as a parameter and treats wildcard characters literally. | High | `6bf2cd8` |
| C2 | Stored cross-site scripting in wallet messages | `web/templates/wallet.html`, transaction history | Pending | A stored message could run script in another student's wallet session, exposing wallet data or triggering actions as that student. The template now escapes transaction messages. | High | `cc5c0f5` |
| C3 | Shell invocation and missing file containment in export metadata | `web/app.py`, `admin_export_info()`, `POST /admin/export-info` | Pending | An administrator-controlled filename could affect a shell command or reach file metadata outside the export directory. The route now uses filesystem metadata directly and requires a resolved regular file inside the export directory. | High | `4768bd8` |
| C4 | Development debugger enabled | `web/app.py`, application startup | Pending | An unhandled request failure could expose a detailed traceback and interactive debugger to clients who could reach the app, increasing the impact of a server error. The application starts with debugging disabled. | High | `98619e6` |
| C5 | Database diagnostics disclosed by the health endpoint | `web/app.py`, `healthz()`, `GET /healthz` | Pending | A caller could obtain internal connection details from database error responses. The service now logs the exception internally and returns a generic failure. | Low | `98619e6` |
| C6 | Web and database ports published on all interfaces | `docker-compose.yml`, `web.ports` and `db.ports` | Pending | Hosts that could reach the machine could connect to services intended for a local lab. Both published ports now bind to loopback. | Medium | `d62762d` |
| C7 | Web container ran as root with default privileges | `web/Dockerfile`; `docker-compose.yml`, web service options | Pending | Compromise of the web process would expose a more privileged container account. The process now uses a non-root identity with all capabilities dropped and privilege escalation disabled. | Medium | `d62762d` |
| C8 | Shared database administrator credential used by the app | `docker-compose.yml`; `db/start.sh`; `db/setup.sh`; `web/app.py`, `get_db()` | Pending | Exposure of the application connection credential could grant PostgreSQL administrator privileges. Provisioning now creates a separate app login with a generated password and disables password authentication for the maintenance role. | High | `7f222e0` |
| C9 | Sensitive local configuration retained in Git history | Historical `.env`, introduced at `4b89c81`; `.gitignore` | Pending | Prior revisions retain configuration fields for database and administrator credentials. Removing the file from the current tree leaves earlier revisions readable. | High | Partial. `fbf6815` stopped tracking the file. `7f222e0` retired the old Compose maintenance password in provisioned databases. Historical references remain, and the status of other deployments was not verified. |

The admin log-count route was also reviewed. It invokes `grep` as an argument list with an end-of-options marker and a ten-second timeout. A normal admin log count passed. The handler ignores the subprocess exit status and does not catch timeouts, so a failed search can be reported as a zero count or a server error. This behavior was identified by code review and remains open.

## Independent defensive verification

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

## The most severe flaw

The highest-severity finding is the original browser session design. Predictable signing credentials and trust in client-side role claims put every privileged browser action at risk. The fix uses strong signing keys and resolves the caller's identity and role from a revocable server-side session on each request.
