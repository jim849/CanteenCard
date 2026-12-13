#!/bin/sh
set -eu

# The upstream entrypoint needs a password for the initial database creation.
# The setup service removes this account's network password after initialization.
POSTGRES_PASSWORD=$(od -An -v -N32 -tx1 /dev/urandom | tr -d '[:space:]')
test "${#POSTGRES_PASSWORD}" -eq 64
export POSTGRES_PASSWORD
exec /usr/local/bin/docker-entrypoint.sh postgres
