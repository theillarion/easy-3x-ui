#!/bin/sh
set -eu

coverage_mode=${1:-}
if [ "$#" -gt 1 ] || { [ -n "$coverage_mode" ] && [ "$coverage_mode" != "--report-only" ]; }; then
    echo "Usage: $0 [--report-only]" >&2
    exit 2
fi

root=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
daemon="setup3ui-test-$$"
scratch="$daemon-files"
report="$root/coverage-report"
mkdir -p "$report"

cleanup() {
    docker container rm -f -v "$daemon" >/dev/null 2>&1 || :
    docker volume rm "$scratch" >/dev/null 2>&1 || :
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

docker volume create "$scratch" >/dev/null
docker run -d --privileged --name "$daemon" -v "$scratch:/sandbox" docker:28-dind \
    dockerd --host=unix:///sandbox/docker.sock --storage-driver=vfs >/dev/null

attempt=0
until docker exec "$daemon" docker --host unix:///sandbox/docker.sock info >/dev/null 2>&1; do
    attempt=$((attempt + 1))
    if [ "$attempt" -ge 60 ]; then
        docker logs "$daemon" >&2
        exit 1
    fi
    sleep 1
done

# Reuse local copies when available. The private daemon can pull any missing image.
set --
for image in ghcr.io/mhsanaei/3x-ui:v3.13.0 ghcr.io/mhsanaei/3x-ui:2.8.11 \
    setup-3x-ui-caddy:2.11.7-l4 certbot/certbot:v5.1.0 ghcr.io/letsencrypt/pebble:latest python:3.13-slim-trixie; do
    if docker image inspect "$image" >/dev/null 2>&1; then
        set -- "$@" "$image"
    fi
done
if [ "$#" -gt 0 ]; then
    docker image save "$@" | docker exec -i "$daemon" docker --host unix:///sandbox/docker.sock load
fi

# Pre-bake RU geodata into the disposable daemon's 3x-ui v3.13.0 image so offline and
# repeated integration tests do not re-download ~110 MiB per container.
panel_image="ghcr.io/mhsanaei/3x-ui:v3.13.0"
if ! docker exec "$daemon" docker --host unix:///sandbox/docker.sock image inspect "$panel_image" >/dev/null 2>&1; then
    docker exec "$daemon" docker --host unix:///sandbox/docker.sock pull "$panel_image"
fi
geodir="${TMPDIR:-/tmp}/setup3ui-sandbox-geodata"
mkdir -p "$geodir"
for spec in \
    "geoip_RU.dat:https://github.com/runetfreedom/russia-v2ray-rules-dat/releases/latest/download/geoip.dat" \
    "geosite_RU.dat:https://github.com/runetfreedom/russia-v2ray-rules-dat/releases/latest/download/geosite.dat"; do
    name="${spec%%:*}"
    url="${spec#*:}"
    if [ ! -s "$geodir/$name" ]; then
        tmp_geo="$geodir/$name.tmp.$$"
        curl -fsSL "$url" -o "$tmp_geo"
        mv "$tmp_geo" "$geodir/$name"
    fi
done
cat > "$geodir/Dockerfile" <<EOF
FROM $panel_image
COPY geoip_RU.dat geosite_RU.dat /app/bin/
EOF
tar -C "$geodir" -cf - Dockerfile geoip_RU.dat geosite_RU.dat | \
    docker exec -i "$daemon" docker --host unix:///sandbox/docker.sock build -q -t "$panel_image" - >/dev/null

run() {
    docker run --rm --network "container:$daemon" -v "$root:/work:ro" -v "$scratch:/sandbox" \
        -v "$report:/report" -e SUITE=trixie -e PYTHONDONTWRITEBYTECODE=1 \
        -e DOCKER_HOST=unix:///sandbox/docker.sock setup3ui-test:trixie "$@"
}

docker build -t setup3ui-test:trixie -f "$root/tests/sandbox/Dockerfile" "$root/tests/sandbox"
status=0
run sh -ec '
    ln -sf /sandbox/docker.sock /var/run/docker.sock
    mkdir -p /sandbox/trixie/tmp
    export TMPDIR=/sandbox/trixie/tmp COVERAGE_FILE=/sandbox/trixie/.coverage
    status=0
    for group in tests tests/integration; do
        python3 -m coverage run --rcfile=tests/sandbox/.coveragerc -m unittest discover -s "$group" -v || status=1
    done
    COVERAGE_PROCESS_START=/work/tests/sandbox/.coveragerc \
        python3 -m unittest discover -s tests/functional -v || status=1
    exit "$status"
' || status=1

run sh -ec '
    export COVERAGE_FILE=/sandbox/.coverage
    python3 -m coverage combine --rcfile=tests/sandbox/.coveragerc /sandbox/trixie
    python3 -m coverage report --rcfile=tests/sandbox/.coveragerc > /report/coverage.txt
    python3 -m coverage json --rcfile=tests/sandbox/.coveragerc -o /report/coverage.json
    cat /report/coverage.txt
' || status=1
if [ "${coverage_mode:-}" != "--report-only" ]; then
    run python3 tests/sandbox/report.py /report/coverage.json || status=1
fi
exit "$status"
