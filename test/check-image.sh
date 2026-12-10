#!/usr/bin/env bash
# Functional acceptance of the candidate image for one platform.
#
# Called by the shared image-release workflow with IMAGE_REF and PLATFORM set.
# Runs the production image (distroless, no shell, no overrides) with no Vault
# and no AWS available, and verifies that it starts as the non-root user, is
# really the requested architecture, and serves the probe endpoints as designed:
#   /readyz  answers independently of any dependency (readiness and liveness)
#   /healthz fails while Vault is unreachable (it traverses Vault; startup probe)
set -euo pipefail

: "${IMAGE_REF:?IMAGE_REF is required}"
: "${PLATFORM:?PLATFORM is required}"

name="acpm-check-$$"
cleanup() {
    docker rm -f "${name}" >/dev/null 2>&1 || true
}
trap cleanup EXIT

want_arch="${PLATFORM#*/}"
want_arch="${want_arch%%/*}"
got_arch="$(docker image inspect --platform "${PLATFORM}" --format '{{.Architecture}}' "${IMAGE_REF}")"
if [ "${got_arch}" != "${want_arch}" ]; then
    echo "image architecture ${got_arch} != ${want_arch}" >&2
    exit 1
fi

user="$(docker image inspect --platform "${PLATFORM}" --format '{{.Config.User}}' "${IMAGE_REF}")"
if [ "${user}" != "65532:65532" ]; then
    echo "image user ${user} != 65532:65532" >&2
    exit 1
fi

docker run -d --name "${name}" --platform "${PLATFORM}" -p 127.0.0.1::8080 "${IMAGE_REF}" \
    --vault-auth-token check --client-vpn-endpoint-id placeholder --vault-pki-paths pki >/dev/null
port="$(docker port "${name}" 8080/tcp | sed -n '1s/.*://p')"
base="http://127.0.0.1:${port}"

fail() {
    echo "$1" >&2
    docker logs "${name}" >&2 || true
    exit 1
}

# Foreign-architecture images run under emulation, which is slow to start.
ready=""
for _ in $(seq 1 60); do
    if [ "$(docker inspect --format '{{.State.Running}}' "${name}")" != "true" ]; then
        fail "container exited before serving /readyz"
    fi
    if ready="$(curl -fsS --max-time 2 "${base}/readyz" 2>/dev/null)"; then
        break
    fi
    ready=""
    sleep 1
done
[ "${ready}" = "OK" ] || fail "/readyz did not answer OK (got '${ready}')"

status="$(curl -sS -o /dev/null -w '%{http_code}' --max-time 20 "${base}/healthz")"
[ "${status}" = "500" ] || fail "/healthz with Vault unreachable returned ${status}, want 500"

echo "OK ${IMAGE_REF} ${PLATFORM}"
