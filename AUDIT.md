# Audit of CanteenCard

## Group

| Name | GitHub login | Role | Student ID |
|---|---|---|---|
| Xu Zheming (Jim) | `jim849` | A | 2023901704 |
| Xu Jiexiang (Kane) | `KaneXu2005` | B | 2023901702 |
| Chen Yuchen (Enzo) | `chenyuchen976` | C | 2023905940 |

## Findings

Xu Zheming (Jim) personally tested and observed findings A1–A7 on the original
version, Xu Jiexiang (Kane) did the same for B1–B7, and Chen Yuchen (Enzo) for
C1–C9. The table summarizes the original findings and the documented regression
checks on the fixed versions. The severity ratings are provisional.

| # | Finding | Where | Original-version observation | Fixed-version verification | Impact | Severity | Fixed? (commit) |
|---|---|---|---|---|---|---|---|
| A1 | Unsalted MD5 password storage | `web/app.py`, password handling and `db/init.sql` | The baseline used MD5 without a per-account salt. | Xu Zheming signed in as Alice and confirmed that her fixed-version record used scrypt. | Exposure of stored hashes would permit inexpensive offline password guesses and reveal identical passwords. | High | `89a53d5` |
| A2 | Predictable session signing and trusted client-side role claims | `web/app.py`, session handling and `login_required()` | The baseline trusted role claims from a browser session signed with a predictable key and had no server-side session registry. | Xu Zheming confirmed that opening the wallet after sign-out redirected to login on the fixed version. | Browser actions could be exposed under an impersonated user's role. | Critical | `5ee8563` |
| A3 | Predictable JWT signing key and missing expiry and session checks | `web/app.py`, `verify_jwt()` and `current_identity()` | The baseline verified HS256 signatures using a predictable default key and lacked expiration and active-session checks. | On the fixed version, Xu Zheming observed HTTP `200` before logout and `401` afterward for the same Bearer token and receipt. | API identities could be impersonated and issued credentials could remain usable after the intended session ended. | High | `7c070af` |
| A4 | Missing cashier role check on browser top-up | `web/app.py`, `topup()` | The baseline handler checked login only. | Xu Zheming's simulated student test returned `302` to `/login` with zero calls to the credit function on the fixed version. | A signed-in non-cashier could reach the code that changes a card balance. | High | `5027f2b` |
| A5 | Unvalidated role on account creation | `web/app.py`, `admin_users()` | The baseline stored an administrator's submitted role value without an allowlist. | Xu Zheming's test of an unsupported role on the fixed version produced a rejection message and zero database calls. | An administrator could create an account outside the application's supported role model. | Low | `5027f2b` |
| A6 | Missing CSRF protection on browser actions | `web/app.py`, state-changing browser handlers and form templates | The baseline handlers lacked token checks and logout changed state on GET. | Xu Zheming's fixed-version validator test returned `400` for a missing token and accepted a matching test token. | Unwanted state changes could occur under an authenticated browser session. | High | `32817a4` |
| A7 | Unlimited login attempts | `web/app.py`, `login()` | The baseline had no attempt limit. | Xu Zheming's fixed-version test allowed ten attempts and then returned `429` with `Retry-After: 60`. The limit reset after the simulated window. | Online password guesses faced no application-level throttling. | Medium | `8ef4f11` |
| B1 | Invalid monetary amounts | `web/app.py`, `parse_amount()` and fund routes | The baseline rounded amounts without enforcing a shared positive, finite, exact-cent range. | Xu Jiexiang's fixed-version run accepted valid amounts and rejected invalid ones without changing the tested balances or ledger. | Invalid amounts could distort a credit, debit, or receipt total. | High | `af039c7` |
| B2 | Malformed top-up JSON and numeric precision loss | `web/app.py`, `api_topup()` | The baseline assumed a JSON object and decoded fractional values as floats. | Xu Jiexiang's fixed-version run preserved a valid decimal amount and returned `400` for invalid input. | Some requests could cause a server error or lose monetary precision. | Low | `4ee0eeb` |
| B3 | Non-atomic transfer updates | `web/app.py`, `transfer()` and `write_transaction()` | The baseline wrote the debit, credit, and ledger entry in separate autocommit calls. | Xu Jiexiang completed a valid transfer on the fixed version. A separate controlled write failure left balances and the ledger unchanged. | A partial transfer could leave balances and receipts out of agreement. | High | `98f802f` |
| B4 | Missing available-balance enforcement | `web/app.py`, `transfer()` | The baseline lacked a funds check under an account lock. | Xu Jiexiang's fixed-version run recorded two accepted and two refused transfers in a concurrent test. The final balances agreed with the ledger. | Transfers could reduce a sender's balance below zero. | High | `98f802f`, `19d3174` |
| B5 | Non-atomic top-up updates | `web/app.py`, `credit_card()` and both top-up routes | The baseline credited the account and wrote its receipt separately. | Xu Jiexiang's fixed-version run confirmed matching receipts for successful credits and unchanged data after simulated write failures. | A credit might be applied without its matching receipt. | Medium | `5ca75c8` |
| B6 | Inconsistent wallet balance and history | `web/app.py`, `wallet()` | The baseline read balance and history separately. | Xu Jiexiang confirmed that the two wallets showed the same test transfer and that sampled wallet views stayed consistent during concurrent credits on the fixed version. | Wallet balances and histories could describe different points in time. | Low | `217dfca` |
| B7 | Missing receipt ownership check | `web/app.py`, `api_receipt()` | The baseline looked up a receipt by ID after authentication. | On the fixed version, Xu Jiexiang observed `200` for a participant and `404` for an unrelated test student. | One authenticated user could read another transaction's receipt. | High | `572b1e1` |
| C1 | SQL injection in student search | `web/app.py`, `search()` | The baseline included search text directly in the SQL statement. | Chen Yuchen confirmed that an ordinary search returned the expected student. The fix’s parameter binding was also confirmed in source. | Search input could alter the intended query and expose database data. | High | `6bf2cd8` |
| C2 | Stored cross-site scripting in wallet messages | `web/templates/wallet.html`, transaction history | The baseline exempted stored messages from HTML escaping. | Chen Yuchen confirmed that the fixed wallet displayed harmless markup as literal text. | Stored input could execute as script in another student's browser session. | High | `cc5c0f5` |
| C3 | Shell invocation and missing file containment in export metadata | `web/app.py`, `admin_export_info()` | The baseline used a shell and did not verify that the resolved file stayed inside the export directory. | Codex ran three fixed-version administrator checks. | Export lookup could affect command processing or disclose file metadata outside the export directory. | High | `4768bd8` |
| C4 | Development debugger enabled | `web/app.py`, startup | The baseline enabled debug mode. | Chen Yuchen confirmed that the fixed service log showed debug mode off. | An unhandled request failure could expose traceback and debugger information. | High | `98619e6` |
| C5 | Database diagnostics disclosed by the health endpoint | `web/app.py`, `healthz()` | The baseline returned database exception details to the client. | Chen Yuchen confirmed a healthy response on the fixed version. A separate automated fault check returned a generic error. | Callers could read internal database connection details. | Low | `98619e6` |
| C6 | Web and database ports published on all interfaces | `docker-compose.yml`, port mappings | The baseline published ports without a loopback host binding. | Chen Yuchen checked that the fixed version bound both published ports to `127.0.0.1`. | Other hosts could reach services intended for a local lab. | Medium | `d62762d` |
| C7 | Web container ran as root with default privileges | `web/Dockerfile` and the Compose Web service | The baseline selected no non-root user and allowed broad write permissions. | Chen Yuchen confirmed that the fixed process used UID `10001`, had zero effective capabilities, and had no-new-privileges enabled. | A compromised Web process would have broader access within the container. | Medium | `d62762d` |
| C8 | Shared database administrator credential used by the app | `docker-compose.yml`, `db/setup.sh` and `web/app.py` | The baseline Web process used the database initialization role. | Chen Yuchen confirmed that the fixed Web service used a separate role without PostgreSQL administrative privileges. | Exposure of the application connection credential could grant database administrator access. | High | `7f222e0` |
| C9 | Sensitive local configuration retained in Git history | Historical `.env`, `.gitignore`, and Compose credential setup | The file was absent from the baseline tree but remained in earlier revisions. | Chen Yuchen confirmed that `.env` was untracked and ignored in the fixed checkout. Automated follow-up verified that the retired administrator password was rejected on both fresh and upgraded Compose databases. | People with repository access could read earlier configuration values. The previous database and administrator passwords are retired in updated Compose installations. | High | Partial: `fbf6815` stopped tracking the file, `7f222e0` retired the previous Compose database password, and `828f84f` rotated the built-in administrator password. Historical data remains. |

## Findings and fixes by area

### First-hand findings on the original version

The table describes the findings against the group’s starting revision
`9cab2a9` and lists the corresponding changes on `main`.

| Item | Observation at `9cab2a9` | Change on `main` |
|---|---|---|
| A1 | `hash_password()` at `9cab2a9` hashed passwords directly with MD5 and no per-account salt. Identical passwords therefore produced identical digests. | `89a53d5` added salted scrypt storage and a legacy migration path. |
| A2 | Normal logout at `9cab2a9` cleared the Flask browser session and redirected to `/login`. The application had no server-side session registry or session record to revoke. | `5ee8563` added server-side session lookup and revokes the session record on logout. |
| A3 | `verify_jwt()` at `9cab2a9` checked the HS256 signature using a predictable default signing key. It lacked checks for token expiration and an active server-side session. | `7c070af` uses stronger signing keys, requires expiration, and checks the corresponding active session. |
| A4 | At `9cab2a9`, `cashier()` and `api_topup()` required the cashier role. The browser top-up handler `topup()` required a login only. | `5027f2b` added the cashier role check to the browser top-up handler. |
| A5 | At `9cab2a9`, creating an account required the administrator role. The handler stored the submitted role without checking whether the application supported it. | `5027f2b` restricts account creation to the `student`, `cashier`, and `admin` role values. |
| A6 | At `9cab2a9`, the browser forms carried no CSRF tokens, and the handlers for state-changing requests did not validate them. `GET /logout` cleared the browser session directly. | `32817a4` added token validation to the protected request handlers and requires a CSRF-protected `POST` to sign out. |
| A7 | At `9cab2a9`, a failed login displayed `Wrong username or password.`. The application had no attempt limit and returned neither HTTP `429` nor a `Retry-After` header on that path. | `8ef4f11` added a per-client attempt limit and returns HTTP `429` with `Retry-After` when the limit is reached. |
| B1 | `parse_amount()` rounded amounts to two decimal places. It lacked a shared check for finite, positive amounts that fit the database and represent exact cents. | `af039c7` added finite, positive, exact-cent and storage-range checks. |
| B2 | `api_topup()` assumed the decoded JSON body was an object. Fractional JSON numbers went through binary floating-point decoding before amount validation. | `4ee0eeb` validates the JSON object shape and decodes numbers directly as `Decimal`. |
| B3 | `transfer()` called the autocommit database helper separately for the debit, credit, and ledger entry. | `98f802f` puts those writes in a single transaction so they can be rolled back together. |
| B4 | `transfer()` debited the sender without checking available funds or locking the affected account rows in the transfer transaction. | `98f802f` introduced account row locking. `19d3174` checks available funds while those locks are held. |
| B5 | `credit_card()` updated the balance and inserted the top-up receipt through separate autocommit calls. | `5ca75c8` puts both writes in one transaction for browser and JSON top-ups. |
| B6 | `wallet()` read the balance and transaction history with two database calls. A transaction committed between the calls could make the results reflect different points in time. | `217dfca` reads both together in a single query. |
| B7 | `api_receipt()` authenticated the caller and looked up the receipt by ID alone. The lookup lacked a transaction-participant check. | `572b1e1` constrains the lookup to transactions in which the caller participated. |
| C1 | `search()` concatenated the submitted search text into the SQL statement. | `6bf2cd8` binds the search input as a SQL parameter and treats wildcard characters literally. |
| C2 | The wallet template explicitly exempted stored messages from HTML escaping. | `cc5c0f5` restores default template escaping for those messages. |
| C3 | `admin_export_info()` passed the submitted filename to a shell command without resolving it to a regular file inside the export directory. | `4768bd8` reads file metadata directly and checks that the resolved regular file is inside the export directory. |
| C4 | The Flask entry point enabled the development debugger. | `98619e6` disables debug mode in the entry point. |
| C5 | `healthz()` included the underlying database exception in its HTTP `500` response. | `98619e6` returns a generic error and sends diagnostic details to the server log. |
| C6 | Compose published the Web and PostgreSQL ports without a loopback host binding. | `d62762d` binds ports `8081` and `5433` to `127.0.0.1`. |
| C7 | The Web image did not select a non-root runtime user. Some application files or directories were writable by other users. | `d62762d` configures a non-root user, narrows file permissions, drops capabilities, and prevents privilege escalation. |
| C8 | The Web service connected as the same PostgreSQL role used for database initialization. | `7f222e0` provisions a separate, restricted Web role and removes the maintenance role's network password. |
| C9 | The `.env` file was already absent from the `9cab2a9` tree, but the earlier commit `4b89c81` containing it was still reachable. | `fbf6815` stopped tracking `.env` before the baseline. `7f222e0` retired the old Compose maintenance password, and `828f84f` rotates the built-in administrator password on startup. The historical file remains reachable. |

### A — Authentication and authorization

| # | Finding | Where | Impact or change | Provisional severity | Fix on `main` |
|---|---|---|---|---|---|
| A1 | Unsalted MD5 password storage | `web/app.py`, `verify_password()`; `db/init.sql` | Exposure of the password table enabled inexpensive offline guessing and revealed which accounts shared a password. Scrypt protects new passwords and legacy accounts migrate during startup and login. | High | `89a53d5` |
| A2 | Predictable session signing and trusted client-side role claims | `web/app.py`, `signing_key()`, `lookup_session()`, `login_required()`; Compose configuration | An impersonated browser session could reach protected functions with the claimed role. The fix generates strong signing keys, stores sessions in PostgreSQL, resolves identity and role from the database, and revokes sessions on logout. | Critical | `5ee8563` |
| A3 | Weak JWT signing key and missing token expiration | `web/app.py`, `verify_jwt()` and `current_identity()` | The original verifier checked the HS256 signature using a predictable default signing key and lacked an expiration check. The fix uses stronger key material, requires expiration, and checks that the token belongs to an active session. | High | `7c070af` |
| A4 | Missing cashier role check on the browser top-up route | `web/app.py`, `topup()`, `POST /topup` | A signed-in student could perform a cashier operation and alter a card balance. The route now requires the cashier role. | High | `5027f2b` |
| A5 | Unvalidated role on account creation | `web/app.py`, `admin_users()`, `POST /admin/users` | A caller who already had administrator privileges could create an account with an unsupported role, putting it outside the expected authorization and navigation rules. The handler now allows only the three defined roles. | Low | `5027f2b` |
| A6 | Missing CSRF protection on browser actions | `web/app.py`, `require_form_csrf()`, `logout()`, `api_topup()` and other session-based POST handlers; form templates | A browser acting with the victim's session could submit unwanted state changes within the victim's permissions. Protected forms and session-authenticated JSON requests now require a CSRF token. Logout requires POST. | High | `32817a4` |
| A7 | Unlimited login attempts | `web/app.py`, `login()`, `reserve_login_attempt()` | Repeated password guesses could be submitted without any application-level delay. The fix limits attempts per client address in the running process and returns `429` with `Retry-After`. | Medium | `8ef4f11` |

### B — Transactions, balances and receipt access

| # | Finding | Where | Impact or change | Provisional severity | Fix on `main` |
|---|---|---|---|---|---|
| B1 | Monetary amount validation | `web/app.py`, `parse_amount()` and its transfer and top-up callers | Invalid amounts could distort the debit, credit or recorded value. Require a finite, positive amount represented exactly in cents and within the database range. | High | `af039c7` |
| B2 | JSON top-up input and numeric precision | `web/app.py`, `api_topup()` (`POST /api/topup`) | An invalid JSON shape could fail with a server error, and binary floating-point conversion could hide fractional-cent precision. Require an object and decode numbers directly as Decimal. | Low | `4ee0eeb` |
| B3 | Transfer updates and ledger atomicity | `web/app.py`, `transfer()` (`POST /transfer`) and `write_transaction()` | An interrupted transfer could leave a partial balance change or omit the ledger entry. Commit the debit, credit and transfer record in one transaction. | High | `98f802f` |
| B4 | Available funds and concurrent transfers | `web/app.py`, `transfer()` (`POST /transfer`) | A transfer could drive the sender balance below zero. Check available funds while the accounts are locked and refuse an overdraft. | High | `19d3174` |
| B5 | Top-up balance and receipt atomicity | `web/app.py`, `credit_card()`, `topup()` and `api_topup()` | A failed ledger insert could leave a credited balance without a receipt. Use one transaction for the credit and receipt on both routes. | Medium | `5ca75c8` |
| B6 | Consistent wallet balance and history | `web/app.py`, `wallet()` (`GET /wallet`) | Concurrent writes could make the displayed balance and history describe different points in time. Read them in one query. | Low | `217dfca` |
| B7 | Missing receipt ownership check | `web/app.py`, `api_receipt()` (`GET /api/receipt/<int:receipt_id>`) | An unrelated authenticated account could read transaction details. Require the authenticated identity to be the sender or recipient. | High | `572b1e1` |

### C — Input handling, administration and deployment

**Fixed revision for the main regression run** [`602b48b`](https://github.com/jim849/CanteenCard/tree/602b48b) · [Team audit](https://github.com/jim849/CanteenCard/blob/602b48b/AUDIT.md)

Chen completed eight personal checks on the fixed version. Codex ran three additional administrator checks for C3. **All recorded checks passed within their stated scope. C9 remains partially remediated** because earlier revisions retain the configuration file.

#### Fixed-version test environment

Chen built the isolated Docker Compose project `enzo-verification` on Windows with fresh data and credential volumes. Times for personal checks are local.

![03 Checkout and time](docs/audit/part-c/03.png)

*Figure 03 — Checkout and time*

![04 Compose build](docs/audit/part-c/04.png)

*Figure 04 — Compose build*

#### C1 — SQL injection in student search

**Severity** High  
**Location** `web/app.py`, `search()`, `GET /search`  
**Fix** `6bf2cd8`

A signed-in caller could alter the search query beyond the intended student lookup and potentially expose database data. The fix binds the search input as a parameter and treats wildcard characters literally.

##### Fixed-version check by Chen Yuchen

**Expected** A normal student search returns the matching account.

**PASS.** Signed in as Alice, Chen searched for `bob`. The table showed one row, card 5 and username `bob`.

Codex also confirmed literal handling of `_` and `%` on `7e4102a`.

![07 Student search](docs/audit/part-c/07.png)

*Figure 07 — Student search*

#### C2 — Stored cross-site scripting in wallet messages

**Severity** High  
**Location** `web/templates/wallet.html`, transaction history  
**Fix** `cc5c0f5`

A stored message could run script in another student's wallet session, exposing wallet data or triggering actions as that student. The template now escapes transaction messages.

##### Fixed-version check by Chen Yuchen

**Expected** Harmless formatting tags remain visible as text in wallet history.

**PASS.** Chen sent €1.00 from Alice to Bob. The wallet displayed “Money sent.” and the balance fell from €20.00 to €19.00. Receipt #26 showed `Enzo <b>Lunch</b> Test` literally, including both tags, in Alice’s history.

Codex also confirmed escaped markup in the wallet response on `7e4102a`.

#### C3 — Shell invocation and missing file containment in export metadata

**Severity** High  
**Location** `web/app.py`, `admin_export_info()`, `POST /admin/export-info`  
**Fix** `4768bd8`

An administrator-controlled filename could affect a shell command or reach file metadata outside the export directory. The route now uses filesystem metadata directly and requires a resolved regular file inside the export directory.

##### Automated administrator regression

**PASS · 3 of 3 checks · Codex · 15 December 2026, 12:58:27 UTC**

Codex ran the Flask test client in a separate Compose project, `c3report`, with fresh PostgreSQL 15 fixtures. The cached image used application and database sources checked against `602b48b`. The harness created an application session for the seeded administrator and supplied form CSRF tokens. These results cover route behavior with an established session.

| Request | Expected result | Actual response |
|---|---|---|
| POST `/admin/export-info` for `transactions-2026-11.csv` | Return the fixture’s size and modification information. | **PASS** · HTTP 200 · response contained `50 bytes, modified`. |
| POST `/admin/export-info` for `missing.csv` | Return a generic missing-file message. | **PASS** · HTTP 200 · `Export file not found.` |
| POST `/admin/log-count` for `FixtureCountQ` | Count one inserted test marker. | **PASS** · HTTP 200 · `1 line(s)`. |

The web container’s `/var/log/canteencard/app.log` recorded both the export lookup and the marker at 12:58:27 UTC. The log-count regression covered normal operation. Handling subprocess failures and timeouts remains a separate follow-up for `/admin/log-count`.

#### C4 — Development debugger enabled

**Severity** High  
**Location** `web/app.py`, application startup  
**Fix** `98619e6`

An unhandled request failure could expose a detailed traceback and interactive debugger to clients who could reach the app, increasing the impact of a server error. The application starts with debugging disabled.

##### Fixed-version check by Chen Yuchen · 13:54:45

**Expected** Debug mode is off at startup.

**PASS.** The web service log showed `Debug mode: off`.

![09 Debug mode](docs/audit/part-c/09.png)

*Figure 09 — Debug mode*

#### C5 — Database diagnostics disclosed by the health endpoint

**Severity** Low  
**Location** `web/app.py`, `healthz()`, `GET /healthz`  
**Fix** `98619e6`

A caller could obtain internal connection details from database error responses. The service now logs the exception internally and returns a generic failure.

##### Fixed-version check by Chen Yuchen · 13:55:20

**Expected** A healthy database produces HTTP 200 and a short success body.

**PASS.** GET `/healthz` returned `HTTP/1.1 200 OK`, content length 2 and body `ok`.

**Additional automated check by Codex on `7e4102a`.** A simulated database failure returned HTTP 500 with `db unavailable` and a private exception logging call for anonymous requests. A signed-in request failed earlier during identity loading and returned generic HTML 500. Both responses kept diagnostics private. This response-format difference remains relevant to C5.

![10 Health response (body continues in screenshot 11)](docs/audit/part-c/10.png)

*Figure 10 — Health response (body continues in screenshot 11)*

#### C6 — Web and database ports published on all interfaces

**Severity** Medium  
**Location** `docker-compose.yml`, `web.ports` and `db.ports`  
**Fix** `d62762d`

Hosts that could reach the machine could connect to services intended for a local lab. Both published ports now bind to loopback.

##### Fixed-version check by Chen Yuchen · 13:51:37

**Expected** Both published ports bind to IPv4 loopback.

**PASS.** Compose showed `127.0.0.1:8081 → 5000/tcp` for web and `127.0.0.1:5433 → 5432/tcp` for PostgreSQL.

![05 Published ports](docs/audit/part-c/05.png)

*Figure 05 — Published ports*

#### C7 — Web container ran as root with default privileges

**Severity** Medium  
**Location** `web/Dockerfile`; `docker-compose.yml`, web service options  
**Fix** `d62762d`

Compromise of the web process would expose a more privileged container account. The process now uses a non-root identity with all capabilities dropped and privilege escalation disabled.

##### Fixed-version check by Chen Yuchen · 13:55:30

**Expected** The web process runs as a non-root user with no effective capabilities and privilege escalation disabled.

**PASS.** The process ran as `canteencard` with UID and GID 10001. In `/proc/1/status`, all UID fields were 10001, `CapEff` was zero and `NoNewPrivs` was 1.

![11 Health response body and web process privileges](docs/audit/part-c/11.png)

*Figure 11 — Health response body and web process privileges*

#### C8 — Shared database administrator credential used by the app

**Severity** High  
**Location** `docker-compose.yml`; `db/start.sh`; `db/setup.sh`; `web/app.py`, `get_db()`  
**Fix** `7f222e0`

Exposure of the application connection credential could grant PostgreSQL administrator privileges. Provisioning now creates a separate app login with a generated password and disables password authentication for the maintenance role.

##### Fixed-version check by Chen Yuchen · 13:55:57–13:56:20

**Expected** The web service uses a separate restricted role and an owner-readable credential file.

**PASS.** PostgreSQL reported superuser, database creation and role creation as false for `canteencard_web` and true for `canteencard`. The web configuration selected `canteencard_web`. The credential file belonged to OS user `canteencard` with mode `0400`.

![12 PostgreSQL roles](docs/audit/part-c/12.png)

*Figure 12 — PostgreSQL roles*

![13 Credential file permissions](docs/audit/part-c/13.png)

*Figure 13 — Credential file permissions*

#### C9 — Sensitive local configuration retained in Git history

**Severity** High  
**Location** Historical `.env`, introduced at `4b89c81`; `.gitignore`  
**Fix** Partial. `fbf6815` stopped tracking the file. `7f222e0` retired the old Compose maintenance password in provisioned databases. `828f84f` provisions a generated password for the built-in `admin` account on fresh and existing Compose databases and revokes that account's previous sessions. Historical references remain.

Prior revisions retain configuration fields for database and administrator credentials. Removing the file from the current tree leaves earlier revisions readable.

##### Git tracking and history check by Chen Yuchen on the fixed revision · 13:56:31

**Expected** Git ignores `.env` in the checked-out revision. The addition and removal remain visible in Git history.

**PASS for current tracking controls.** Git reported no tracked `.env` and matched line 8 of `.gitignore`. History showed addition in `4b89c81` and removal in `fbf6815`. Earlier copies remain accessible.

![14 Git tracking history](docs/audit/part-c/14.png)

*Figure 14 — Git tracking history*

##### Credential rotation regression by Codex · 15 December 2026

Codex tested `828f84f` on both a fresh Compose database and an upgrade from
`9829435`. The retired password was rejected and the generated `admin` password
opened `/admin`.
The upgrade revoked an existing test administrator session and preserved
the Alice test session record. Restarting retained the generated password.
The same login checks passed against the existing local database. Alice
could log in and saw EUR 20.00. The 15 accounts and their balances, 14 other
password records, and 25 transactions matched before and after the upgrade.
The local record is `output/audit/C9-Administrator-Password-Rotation.txt`.

## Fixed-version regression evidence for A and B

### A — Independent regression on 14 December 2026

The A checks below were recorded on 14 December 2026 against `572b1e1`
in an isolated Docker Compose project.

| Findings | Check on the fixed revision | Result |
|---|---|---|
| A1 | Migrate a dedicated legacy password fixture, then log in normally | Startup wrapped the legacy hash with scrypt. Successful login replaced it with a direct scrypt hash. |
| A2, A3 | Read a fixture's receipt with an active Bearer token, check expiration, then sign out | Active token returned `200`. Expired and revoked tokens returned `401`. The browser session lost access to the wallet after logout. |
| A4, A5 | Check student access to both top-up routes and submit an unsupported role through the admin form | Student form redirected to login, JSON returned `401`, and the target balance stayed €21.25. The invalid role created zero accounts. |
| A6 | Submit a session transfer and JSON top-up with and without CSRF protection | Both missing-token requests returned `400`. Only the approved cashier request credited the fixture, from €21.25 to €22.25. GET logout preserved the session until a CSRF-protected POST. |
| A7 | Check the configured login attempt boundary using a synthetic client address | Ten reservations succeeded. The next request returned `429` with a positive `Retry-After`. |

### B — First-hand verification on the fixed version

Xu Jiexiang (Kane) ran these checks on 15 December 2026 in an isolated Docker
Compose environment. The terminal run on `a437b93` passed all 26 B1–B6
assertions. Xu also submitted the browser transfer that created receipt `#27`
and checked it with a participant session and an unrelated student session.
The [first-hand regression record](#first-hand-regression-record-for-b-on-15-december-2026)
provides the timing and corroboration.

| # | Finding | Where | First-hand observation on the fixed version | Provisional severity | Fix on `main` |
|---|---|---|---|---|---|
| B1 | Invalid monetary amounts | `web/app.py`, `parse_amount()` and fund routes | Exact positive cent amounts passed. Eight invalid inputs were rejected. A rejected transfer left both balances and the transfer count unchanged. | High | `af039c7` |
| B2 | Malformed top-up JSON and numeric precision loss | `web/app.py`, `api_topup()` | A one-cent JSON credit returned `200` and added one ledger entry. A non-object body and a fractional-cent value returned `400`, leaving the card at EUR 4.01 with one entry. | Low | `4ee0eeb` |
| B3 | Non-atomic transfer updates | `web/app.py`, `transfer()` and `write_transaction()` | Xu's EUR 2.50 transfer created receipt `#27` and exactly one entry. In the terminal run, a controlled ledger-write failure preserved both affected balances and created zero entries. | High | `98f802f` |
| B4 | Missing available-balance enforcement | `web/app.py`, `transfer()` | Four simultaneous EUR 3.00 requests against a EUR 7.50 balance produced two successes and two refusals. The sender finished at EUR 1.50 and the ledger gained two entries. | High | `19d3174` |
| B5 | Non-atomic top-up updates | `web/app.py`, `credit_card()`, `topup()` and `api_topup()` | Both top-up routes produced matching receipts. Controlled failures left a test card at EUR 4.00 with zero new receipts, and the API returned `503`. | Medium | `5ca75c8` |
| B6 | Inconsistent wallet balance and history | `web/app.py`, `wallet()` | Both wallets displayed `#27` with balances matching the database. In the concurrent check, all 16 sampled views matched the visible ledger and ended at EUR 2.08 with eight entries. | Low | `217dfca` |
| B7 | Missing receipt ownership check | `web/app.py`, `api_receipt()` | Xu opened his test receipt `#27` as the recipient and received `200`. The unrelated fixture student requested the same receipt and received `404` with `{"error":"not found"}`. Screenshots and server logs match. | High | `572b1e1` |

### B — Automated regression on 15 December 2026

The automated checks used the fixed revision `3d0a9e2`, a fresh isolated
Docker Compose database, and dedicated test accounts. All 34 assertions passed.
Alice logged in, displayed a balance of EUR 20.00, and opened student search.
The earlier integration run also verified that reusing the database volume
preserved the balances and 25 transactions already in that volume.

| Findings | Check on the fixed revision | Observed result |
|---|---|---|
| B1 | Accept exact positive cent amounts and reject invalid values before a transfer changes any data | The parser accepted EUR 0.01, EUR 1.23 with trailing zeros, and EUR 999999.99. It rejected eight invalid inputs. A rejected transfer left balances at EUR 10.00 and EUR 5.00 with zero transfer records. |
| B2 | Preserve an exact cent in the numeric JSON path and reject invalid input | The valid request returned `200` and credited EUR 0.01, bringing the card from EUR 4.00 to EUR 4.01 with one ledger entry. A non-object body and a fractional-cent numeric value both returned `400` and left that state unchanged. |
| B3 | Record a valid transfer and force PostgreSQL to reject the ledger insertion for a separate fixture | The EUR 2.50 transfer brought balances from EUR 10.00 and EUR 5.00 to EUR 7.50 each with one entry. The injected failure left the affected pair at EUR 7.50 and EUR 4.00 with zero entries between them. |
| B4 | Submit four concurrent EUR 3.00 transfers from a sender with EUR 7.50 | Two requests succeeded and two were refused for insufficient funds. The sender and receiver finished at EUR 1.50 and EUR 13.50, and their ledger grew from one transfer to three. |
| B5 | Credit a card through both routes and force ledger failures for a separate test card | Form and JSON credits of EUR 3.25 and EUR 1.00 brought the card from EUR 13.50 to EUR 17.75 with matching receipts. With the injected failure, the form showed an error and JSON returned `503`. The affected card stayed at EUR 4.00 with zero new receipts. |
| B6 | Read an empty wallet and sample balance and history while top-ups run | The wallet showed EUR 2.00 and no history initially. All 16 sampled views agreed with the visible cent-credit entries. The final wallet showed EUR 2.08 and eight entries. |
| B7 | Read a test transfer receipt and a test top-up receipt with session and Bearer authentication | Both participants received `200` through both authentication methods. The unrelated test account received `404` through both methods. Anonymous requests returned `401`. |

### First-hand regression record for B on 15 December 2026

Xu Jiexiang personally submitted a EUR 2.50 transfer from `alice` to
`b_personal_receiver` through the browser on revision `7e4102a` in an isolated
Compose environment. The transfer was recorded at 13:25:53 Europe/Paris.

| Findings | What Xu personally observed | Corroboration |
|---|---|---|
| B3, B6 | The sender wallet displayed “Money sent.” and EUR 17.50. The recipient wallet displayed EUR 7.50. Both histories showed EUR 2.50 and receipt `#27`. | The two wallet screenshots match the read-only database check. Balances started at EUR 20.00 and EUR 5.00. The number of transfers between the accounts increased from zero to one. |
| B7 | Xu opened receipt `#27` in the recipient session and saw the correct parties and amount. Xu then signed in as the unrelated fixture student `b_personal_observer` and opened the same receipt, which returned `{"error":"not found"}`. | Both screenshots match the server responses for `GET /api/receipt/27`: `200` at 13:36:11 and `404` at 13:37:57 Europe/Paris. This checks browser-session authorization on the fixed version. |

This records the successful path on the fixed version. The injected-failure
and concurrent cases above are covered by the separate automated regression.

#### B1–B6 regression run started by Xu Jiexiang

On 15 December 2026 at 13:33:23 Europe/Paris, Xu ran the local test runner
in the terminal against revision `a437b93` and the isolated Compose project.
All 26 assertions passed. The pasted terminal output matches the local evidence
log `b-checks.Sokw77Zn`. The runner used separate test accounts and controlled
faults for the rollback checks.

| Findings | What Xu recorded from his run |
|---|---|
| B1 | Exact positive cent amounts passed. Eight invalid inputs were rejected. A rejected transfer left the fixture balances at EUR 10.00 and EUR 5.00 with zero entries. |
| B2 | A numeric JSON credit returned `200`, added one cent and wrote one entry. A non-object body and a fractional-cent value returned `400`, leaving the card at EUR 4.01 with one entry. |
| B3 | The normal EUR 2.50 transfer brought both fixture balances to EUR 7.50 and generated one entry. The controlled ledger-write failure left the separate affected pair at EUR 7.50 and EUR 4.00 with zero entries between them. |
| B4 | Of four simultaneous EUR 3.00 transfers from a balance of EUR 7.50, two succeeded and two were refused. Balances ended at EUR 1.50 and EUR 13.50, and the ledger went from one entry to three. |
| B5 | The form and JSON credits brought the fixture from EUR 13.50 to EUR 17.75 with matching receipts. Controlled failures left a separate card at EUR 4.00 with zero new receipts. JSON returned `503`. |
| B6 | All 16 sampled wallet views agreed with the entries shown while eight one-cent credits ran. The final wallet showed EUR 2.08 and eight entries. |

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

These screenshots document the fixed-version checks recorded above.

| Check | Screenshot evidence |
|---|---|
| A1 | [A1-Alice-Wallet](docs/audit/part-a/A1-Alice-Wallet.png), [A1-Password-Storage-Scheme](docs/audit/part-a/A1-Password-Storage-Scheme.png) |
| A2 | [A2-Login-Page-After-Logout](docs/audit/part-a/A2-Login-Page-After-Logout.png), [A2-Wallet-Redirect-To-Login](docs/audit/part-a/A2-Wallet-Redirect-To-Login.png) |
| A3 | [A3-Bearer-Receipt-Before-After-Logout](docs/audit/part-a/A3-Bearer-Receipt-Before-After-Logout.png) |
| A4 | [A4-Student-TopUp-Role-Check](docs/audit/part-a/A4-Student-TopUp-Role-Check.png) |
| A5 | [A5-Unsupported-Role-Rejected](docs/audit/part-a/A5-Unsupported-Role-Rejected.png) |
| A6 | [A6-CSRF-Form-Validation](docs/audit/part-a/A6-CSRF-Form-Validation.png) |
| A7 | [A7-Login-Rate-Limit](docs/audit/part-a/A7-Login-Rate-Limit.png) |

## The most severe flaw

The highest-impact finding from Xu Zheming’s testing was the original browser session design (A2). Predictable signing credentials and trust in client-side role claims put every privileged browser action at risk. The fix uses strong signing keys and resolves the caller's identity and role from a revocable server-side session on each request.
