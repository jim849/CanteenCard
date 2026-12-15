#!/bin/sh
set -eu
umask 077

ensure_password_file() (
    password_file=$1
    if [ ! -s "$password_file" ]; then
        password=$(od -An -v -N32 -tx1 /dev/urandom | tr -d '[:space:]')
        test "${#password}" -eq 64
        temporary_file=$(mktemp "$password_file.XXXXXX")
        trap 'rm -f -- "$temporary_file"' EXIT
        printf '%s\n' "$password" > "$temporary_file"
        mv "$temporary_file" "$password_file"
    fi
    chmod 0400 "$password_file"
    chown 10001:10001 "$password_file"
)

ensure_password_file /run/canteencard/db-password
ensure_password_file "$ADMIN_PASSWORD_FILE"
CANTEENCARD_APP_PASSWORD=$(cat /run/canteencard/db-password)
export CANTEENCARD_APP_PASSWORD

psql --no-psqlrc --set ON_ERROR_STOP=1 --host /var/run/postgresql \
    --username canteencard --dbname canteencard <<'SQL'
\getenv app_password CANTEENCARD_APP_PASSWORD
BEGIN;
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'canteencard_web') THEN
        CREATE ROLE canteencard_web;
    END IF;
END
$$;
ALTER ROLE canteencard_web LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS
    PASSWORD :'app_password';
ALTER ROLE canteencard PASSWORD NULL;
GRANT CONNECT ON DATABASE canteencard TO canteencard_web;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO canteencard_web;
CREATE TABLE IF NOT EXISTS auth_sessions (
    id TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at TIMESTAMPTZ NOT NULL
);
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO canteencard_web;
GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO canteencard_web;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE
    ON TABLES TO canteencard_web;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT USAGE ON SEQUENCES TO canteencard_web;
COMMIT;
SQL
