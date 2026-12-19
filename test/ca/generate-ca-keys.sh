#!/usr/bin/env sh
set -eu
cd "$(dirname "$0")"

for name in user_ca_key host_ca_key; do
    [ -f "$name" ] || ssh-keygen -q -t ed25519 -N "" -f "$name" -C "SSH ${name%%_*} CA for testing"
done

# The server image runs as uid 10001, which cannot read a 0600 key owned by the host user.
chmod 644 user_ca_key host_ca_key
