"""Shared pytest fixtures for the wprotect test suite.

Provides isolated temporary directories, deterministic test keys (never real
production secrets), and sample microservice structures for validating all
five protection phases without touching real workspace repositories.
"""

import os
from pathlib import Path

import pytest


@pytest.fixture()
def sample_aes_key() -> bytes:
    """Generate a fresh random 256-bit AES key for isolated cryptographic tests."""
    return os.urandom(32)


@pytest.fixture()
def sample_microservice_dir(tmp_path: Path) -> Path:
    """Create a realistic miniature Python FastAPI microservice in a temp folder.

    This fixture constructs proprietary modules, configuration files, a dummy
    ONNX binary payload, and an environment template so tests can verify that
    wprotect audits and builds a parallel `_protected` directory while leaving
    every byte of the source microservice untouched.
    """
    svc_dir = tmp_path / "demo_vision_api"
    (svc_dir / "routers").mkdir(parents=True)
    (svc_dir / "states").mkdir(parents=True)
    (svc_dir / "models").mkdir(parents=True)

    (svc_dir / "main.py").write_text(
        '"""Demo FastAPI microservice."""\n'
        "import uvicorn\n"
        "from fastapi import FastAPI\n"
        "from routers.infer import router\n\n"
        "app = FastAPI(title='demo')\n"
        "app.include_router(router)\n\n"
        "if __name__ == '__main__':\n"
        "    uvicorn.run('main:app', host='0.0.0.0', port=8080, reload=True)\n",
        encoding="utf-8",
    )
    (svc_dir / "routers" / "__init__.py").write_text("", encoding="utf-8")
    (svc_dir / "routers" / "infer.py").write_text(
        '"""Inference router."""\n'
        "from states.detector import run_detector\n\n"
        "router = object()\n\n"
        "def handle() -> dict[str, str]:\n"
        "    return {'result': run_detector()}\n",
        encoding="utf-8",
    )
    (svc_dir / "states" / "__init__.py").write_text("", encoding="utf-8")
    (svc_dir / "states" / "detector.py").write_text(
        '"""Proprietary detection algorithm."""\n'
        "import numpy as np\n"
        "import onnxruntime as ort\n\n"
        "def run_detector() -> str:\n"
        "    _ = (np, ort)\n"
        "    return 'ok'\n",
        encoding="utf-8",
    )
    (svc_dir / "models" / "detector_v1.onnx").write_bytes(b"ONNX_DUMMY_WEIGHTS_PAYLOAD" * 64)
    (svc_dir / "requirements.txt").write_text(
        "fastapi==0.115.8\nuvicorn==0.34.0\nnumpy==1.26.4\nonnxruntime==1.19.2\npytest==8.3.4\n",
        encoding="utf-8",
    )
    (svc_dir / "Dockerfile").write_text(
        'FROM python:3.11-slim\nCOPY . /app\nCMD ["bash", "start.sh"]\n',
        encoding="utf-8",
    )
    (svc_dir / "start.sh").write_text("#!/bin/bash\npython3 main.py\n", encoding="utf-8")
    return svc_dir
