# CanteenCard

The campus canteen card. Students keep money on their card, send money to a friend with a
short message, and read their receipts. Cashiers add money to a card at the desk. An admin
manages the users and has two small server tools.

This is a practice app for the Computer Security course. Do not deploy it anywhere real.

## Run it

You need Docker with the Compose plugin.

```
git clone git@github.com:<your-group-fork>/CanteenCard.git canteencard
cd canteencard
docker compose up
```

The first start builds the image, starts PostgreSQL and loads the seed data.
When it is ready, open:

```
http://localhost:8081
```

CanteenCard uses ports **8081** and **5433**, so it can run next to NotesApp.

## Test account

| Role    | Username | Password  |
|---------|----------|-----------|
| Student | `alice`  | `alicepw` |

There are 12 students, 2 cashiers and 1 admin. You get one student account.

## Stack

- Python 3.11 + Flask (server-rendered Jinja2 pages and a small JSON API)
- PostgreSQL 15
- Docker Compose (`web`, `db`, and the one-shot `db-setup` service)

## Reset

```
docker compose down -v   # wipes the database volume
docker compose up        # reloads the seed data
```

After you change the code, rebuild: `docker compose up --build`.

## Your audit

Write your findings in [`AUDIT.md`](AUDIT.md). The project brief is on the course site.

## Team members

Xu Zheming (Jim) 2023901704
Chen Yuchen (Enzo) 2023905940
Xu Jiexiang (Kane) 2023901702

## Project 3 team agreement

The grading setup on the fork's `main` uses Compose ports `8081` and `5433`,
the existing URLs, and the `alice` / `alicepw` login. Alice starts with €20.00
on a fresh database. Use the existing form fields and JSON request and response
formats for valid requests. Agree on any security fix that needs to change an
HTTP method, a client request, or a redirect before editing both sides.
[Course requirements](https://kristenpire.github.io/epita-security-labs/project3/#step-4-fix-on-main)

| Person | Owns | Handoff to the others |
|---|---|---|
| **A** | Login, logout, session and JWT handling, password storage, role checks and CSRF | Owns `login_required()` and `current_identity()` and applies shared guards to routes and forms. Keeps `user_id`, `username`, and `role` available to authenticated callers. Tells B and C how browser forms and API clients authenticate and send CSRF tokens where required. Updates both the login code and seed password hashes if the hash format changes. |
| **B** | Wallet, transfer and top-up rules, receipt access, and transaction consistency | Uses A's identity and role checks. Owns receipt ownership, amount and balance checks, and balance and transaction updates. Keeps the form and JSON top-up routes on the same business logic. Coordinates schema and seed changes with A. |
| **C** | Search, template output, admin export and log tools, Docker and Git history review | Keeps A's form protection when editing templates and checks how stored messages are rendered. Agrees on environment variable names and startup behavior with A before changing Compose or the Dockerfile. |

### Working in shared files

- In a shared route, A owns identity, role and CSRF checks. B owns rules and writes for money or receipts. C owns search, rendering and admin tool behavior. In templates, A owns form protection and C owns how data is displayed.
- If two changes touch the same function, template or seed file, agree who lands first and say which lines or behavior will change. Keep route signatures and helpers stable by default. When an interface must change, update its callers in the same fix.
- Authorized users can read receipts with either a browser session or a valid Bearer token. Check both the browser and JSON flows after changes to shared authentication or top-up logic.

### Authentication for local clients

- Browser clients load the page first, keep its session cookie, and submit the `csrf_token` field with POST forms. For `/api/topup` using the browser session, send that same token in `X-CSRF-Token` and keep the JSON body as before. Bearer clients keep using `Authorization: Bearer …`.
- `GET /logout` shows a confirmation. Submit its form to end the session and revoke its API tokens. Browser sessions last up to 8 hours and Bearer tokens last up to 15 minutes. Reload the wallet to get a current token.
- Compose can run without `SECRET_KEY` and `JWT_SECRET`. The app generates separate random keys in that case, so a web restart requires a new login. If you need keys to survive a restart, use two separate randomly generated values of at least 32 bytes in your local `.env`.
- Login permits ten POST attempts per minute per client address in the local web process. A throttled client receives HTTP 429 and a `Retry-After` header.
- The first start upgrades password storage in an existing database while preserving student and cashier passwords and balances. A database reset is unnecessary.

### Local database access

Both published ports bind to localhost. Compose provisions a dedicated PostgreSQL
login for the web app. Its generated password is kept in a local Docker volume.
For database maintenance, use `docker compose exec db psql -U canteencard -d canteencard`.
Running `docker compose up --build` also upgrades an existing Compose database
and retires the old PostgreSQL password while keeping accounts and transactions.

Compose generates a local password for the built-in `admin` account. The first
startup applies it to new and existing databases and revokes older sessions for
that account. The generated password persists in the local credentials volume.
On macOS, this command copies it for local sign-in.

```bash
docker compose exec -T web cat /run/canteencard/admin-password | pbcopy
```

### Integrating and handing in

1. Start from the latest `main`. Commit each flaw separately and keep shared-file edits focused. If `main` moves before you push, integrate the new commits and rerun the affected checks before pushing.
2. Rebuild after each fix and verify the intended security behavior and normal use. When a change crosses ownership, ask the other owner to check their flow on the combined code.
3. Each person drafts their own `AUDIT.md` rows using evidence they personally verified. A combines the rows, fills in the group table and final three sentences, and records the short commit IDs from `main`. Mark verified findings with no fix as `no`.
4. Before hand-in, B checks normal login, wallet, transfer and receipt use. C checks a fresh Compose startup. A checks that the final report and fixes are on the fork's `main` and that the grading setup still works.
