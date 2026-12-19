#!/usr/bin/env sh
set -eu
cd "$(dirname "$0")"

[ -f test-user-key ] || ssh-keygen -q -t ed25519 -N "" -f test-user-key -C "Test User"
[ -f dummy-host-key ] || ssh-keygen -q -t ed25519 -N "" -f dummy-host-key -C "Dummy Host"
