#!/usr/bin/env bash
# End-to-end test of the local server image and local Go build. Usage: ./run.sh [build|host|user|down], default host
set -euo pipefail

TEST_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_DIR="$(dirname "$TEST_DIR")"
GO_DIR="$REPO_DIR/go-ssh-keysign"
SERVER_DIR="$REPO_DIR/server"
SERVER_MODULE="ssh-key-signer-server"

# Container tooling; set ENGINE=podman COMPOSE="podman compose" to use podman.
ENGINE="${ENGINE:-docker}"
read -r -a COMPOSE_CMD <<< "${COMPOSE:-$ENGINE compose}"
# Tag the compose file runs; override to test a published image instead.
export SERVER_IMAGE="${SERVER_IMAGE:-$SERVER_MODULE:local}"
# The CLI runs in a Linux container of the engine's architecture.
GO_ARCH="${GO_ARCH:-$(go env GOARCH)}"

compose() {
    "${COMPOSE_CMD[@]}" --project-directory "$TEST_DIR" -f "$TEST_DIR/docker-compose.yml" --profile client "$@"
}

client_bin() {
    local name
    name="$(make -s -C "$GO_DIR" getname GO_OS=linux GO_ARCH="$GO_ARCH")"
    echo "/opt/ssh-keysign/$name"
}

# Root, because ssh-keygen aborts for a uid without a passwd entry.
# Keys are copied in, so the certificate dies with the container.
run_client() {
    local script="$1"
    shift
    compose run --rm "$@" client sh -euc "mkdir /keys && cp /src/keys/* /keys/ && rm -f /keys/*-cert.pub
$script"
}

build() {
    "$TEST_DIR/ca/generate-ca-keys.sh"
    "$TEST_DIR/keys/generate-keys.sh"

    make -C "$GO_DIR" build GO_OS=linux GO_ARCH="$GO_ARCH"

    mvn -B -q -f "$SERVER_DIR/pom.xml" package -Pproduction -DskipTests
    local version
    version="$(mvn -q -f "$SERVER_DIR/$SERVER_MODULE/pom.xml" help:evaluate -Dexpression=project.version -DforceStdout)"
    "$ENGINE" build \
        --build-arg APP_NAME="$SERVER_MODULE" \
        --build-arg APP_VERSION="$version" \
        -t "$SERVER_IMAGE" \
        "$SERVER_DIR/$SERVER_MODULE"
}

host() {
    local bin cert=/keys/dummy-host-key-cert.pub
    bin="$(client_bin)"
    run_client "
        $bin host -c /config/host.yml
        ssh-keygen -L -f $cert
        ssh-keygen -L -f $cert | grep -q 'host certificate'
        ssh-keygen -L -f $cert | grep -qx '[[:space:]]*my-test-client'
    "
    echo "host signing OK"
}

# Interactive: open the printed device URL as-is and log in as binarycodes/binarycodes.
user() {
    local bin cert=/keys/test-user-key-cert.pub
    bin="$(client_bin)"
    run_client "
        eval \"\$(ssh-agent -s)\" >/dev/null
        $bin user -c /config/user.yml
        ssh-keygen -L -f $cert
        ssh-keygen -L -f $cert | grep -q 'user certificate'
    " -it
    echo "user signing OK"
}

down() {
    compose down -v --remove-orphans
}

# A fresh stack per run: a running server keeps config it read at startup. compose run starts the dependencies.
with_stack() {
    down
    trap down EXIT
    "$@"
}

case "${1:-host}" in
    build|down) "$1" ;;
    # Always build first, so a run never tests stale code.
    host|user) build; with_stack "$1" ;;
    *) echo "usage: $0 [build|host|user|down]" >&2; exit 2 ;;
esac
