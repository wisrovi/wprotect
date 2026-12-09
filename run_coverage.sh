#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IMAGE_TAG="wprotect-qa:py311"

if ! docker image inspect "${IMAGE_TAG}" >/dev/null 2>&1; then
    bash "${SCRIPT_DIR}/run_tests_docker.sh" --version >/dev/null
fi

docker run --rm \
    -u "$(id -u):$(id -g)" \
    -e PYTHONDONTWRITEBYTECODE=1 \
    -e HOME=/tmp \
    -e COVERAGE_FILE=/tmp/.coverage \
    -e PYTHONPATH=/workspace/src \
    -v "${SCRIPT_DIR}:/workspace" \
    -w /workspace \
    "${IMAGE_TAG}" \
    pytest -p no:cacheprovider --cov=wprotect --cov-branch --cov-report=term-missing --cov-fail-under=85 "$@"
