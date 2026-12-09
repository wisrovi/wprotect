#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IMAGE_TAG="wprotect-qa:py311"

ensure_qa_image() {
    if [[ "${WPROTECT_REBUILD_TEST_IMAGE:-0}" == "1" ]] || ! docker image inspect "${IMAGE_TAG}" >/dev/null 2>&1; then
        echo "[wprotect] Building isolated Docker QA image (${IMAGE_TAG})..."
        docker build -t "${IMAGE_TAG}" -f - "${SCRIPT_DIR}" <<'EOF'
FROM python:3.11-slim-bookworm

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    g++ \
    patchelf \
    binutils \
    shellcheck \
    git \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt /tmp/requirements.txt
RUN python3 -m pip install --upgrade pip setuptools wheel && \
    python3 -m pip install -r /tmp/requirements.txt && \
    python3 -m pip install \
        nuitka==2.6.7 \
        pytest==8.3.4 \
        pytest-cov==6.0.0 \
        black==25.1.0 \
        isort==5.13.2 \
        ruff==0.15.9 \
        mypy==1.15.0 \
        pylint==3.3.4 \
        bandit==1.8.3 \
        interrogate==1.7.0 \
        detect-secrets==1.5.0 \
        types-PyYAML==6.0.12.20241230 && \
    rm -f /tmp/requirements.txt
EOF
    fi
}

ensure_qa_image

if [[ "${1:-}" == "--format" ]]; then
    shift
    docker run --rm \
        -u "$(id -u):$(id -g)" \
        -e PYTHONDONTWRITEBYTECODE=1 \
        -e HOME=/tmp \
        -e PYTHONPATH=/workspace/src \
        -v "${SCRIPT_DIR}:/workspace" \
        -w /workspace \
        "${IMAGE_TAG}" \
        bash -c '
            set -euo pipefail
            isort src/ tests/
            black src/ tests/
            ruff check --fix src/ tests/
        '
elif [[ "${1:-}" == "--qa" ]]; then
    shift
    docker run --rm \
        -u "$(id -u):$(id -g)" \
        -e PYTHONDONTWRITEBYTECODE=1 \
        -e HOME=/tmp \
        -e PYTHONPATH=/workspace/src \
        -v "${SCRIPT_DIR}:/workspace" \
        -w /workspace \
        "${IMAGE_TAG}" \
        bash -c '
            set -euo pipefail
            black --check src/ tests/
            isort --check src/ tests/
            ruff check src/ tests/
            mypy src/wprotect --strict --allow-untyped-decorators --ignore-missing-imports --disallow-untyped-defs --disallow-incomplete-defs
            pylint --rcfile=.pylintrc src/wprotect
            bandit -r src/wprotect -ll
            interrogate -vv --fail-under=100 src/wprotect
            shellcheck run_tests_docker.sh run_coverage.sh
        '
else
    docker run --rm \
        -u "$(id -u):$(id -g)" \
        -e PYTHONDONTWRITEBYTECODE=1 \
        -e HOME=/tmp \
        -e PYTHONPATH=/workspace/src \
        -v "${SCRIPT_DIR}:/workspace" \
        -w /workspace \
        "${IMAGE_TAG}" \
        pytest -p no:cacheprovider "$@"
fi
