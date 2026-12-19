#!/usr/bin/env bash
# End-to-end test of the local server image and local Go build. Usage: ./run.sh [build|up|host|user|down|all]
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

# Runs as root: ssh-keygen aborts for a uid without a passwd entry, so the host uid cannot be used directly.
run_client() {
    compose run --rm "$@"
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

up() {
    compose up -d --wait ssh-keysigner-server
}

host() {
    local bin cert=/keys/dummy-host-key-cert.pub
    bin="$(client_bin)"
    rm -f "$TEST_DIR/keys/dummy-host-key-cert.pub"
    run_client client sh -euc "
        $bin host -c /config/host.yml
        chown $(id -u):$(id -g) $cert
        ssh-keygen -L -f $cert
        ssh-keygen -L -f $cert | grep -q 'host certificate'
        ssh-keygen -L -f $cert | grep -qx '[[:space:]]*my-test-client'
    "
    echo "host signing OK"
}

# Interactive: open the printed device URL as-is and log in as binarycodes/binarycodes.
# Keycloak takes the token issuer from the browser login URL, so the browser must also reach it as sso:8090.
user() {
    local bin cert=/keys/test-user-key-cert.pub
    if command -v getent >/dev/null && ! getent hosts sso >/dev/null; then
        echo "add '127.0.0.1 sso' to /etc/hosts first" >&2
        exit 1
    fi
    bin="$(client_bin)"
    rm -f "$TEST_DIR/keys/test-user-key-cert.pub"
    run_client -it client sh -euc "
        eval \"\$(ssh-agent -s)\" >/dev/null
        $bin user -c /config/user.yml
        chown $(id -u):$(id -g) $cert
        ssh-keygen -L -f $cert
        ssh-keygen -L -f $cert | grep -q 'user certificate'
    "
    echo "user signing OK"
}

down() {
    compose down -v --remove-orphans
}

case "${1:-all}" in
    build|up|host|user|down) "$1" ;;
    all) build; up; host ;;
    *) echo "usage: $0 [build|up|host|user|down|all]" >&2; exit 2 ;;
esac
