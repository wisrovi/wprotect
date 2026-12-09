# wprotect — Corporate AI Microservice IP-Protection & DevSecOps Hardening Platform

> **Author**: WILLIAM R. — AI Leader & Solutions Architect at eCaptureDtech (Badajoz, Extremadura, Spain)
> **License**: MIT
> **Architecture**: WPipe Declarative 5-Phase Pipeline (`wpipe-mcp` 100% Certified)

`wprotect` is an enterprise Python library and CLI platform designed to transform existing Python AI microservices (FastAPI, Flask, Uvicorn, Gunicorn, and worker services) into hardened, verifiable, parallel `<service>_protected/` deployment bundles **without modifying a single byte of the original source tree**.

---

## Key Technologies and Libraries

| Category | Library / Tool | Pinned Version | Architectural Role |
| :--- | :--- | :--- | :--- |
| **Pipeline Engine** | `wpipe` | `2.5.13` | Declarative `@step` orchestration, `ResourceMonitor`, `TaskTimer`, and SQLite tracking |
| **Execution Decorators** | `wdecorators` | `1.2.0` | Deterministic execution timing and observability wrappers |
| **Cryptography (AEAD & Signing)** | `cryptography` | `44.0.2` | Streaming chunked `AES-256-GCM` (`WENC\x02`) model encryption & `Ed25519` manifest signing |
| **Typed Contracts** | `pydantic` | `2.10.6` | Strict 1-class-per-file DTOs (`dto/`) and configuration schemas (`config/`) |
| **Native Compilation** | `nuitka` + `gcc` + `patchelf` | `2.6.7` | Selective compilation of proprietary Python logic into stripped native `.so` extensions |
| **CLI & Templating** | `click`, `PyYAML`, `Jinja2` | `8.1.8` / `6.0.2` / `3.1.5` | Operator CLI (`wprotect`, `wprotect-encrypt`) and Kubernetes/ESO manifest rendering |
| **Structured Logging** | `loguru` | `0.7.3` | Structured pipeline telemetry paired with automatic credential redaction |
| **Supply Chain & K8s Security** | `Cosign`, `ESO`, `Vault`, `Kyverno` | v2 / v1beta1 | Image signing (`image@sha256:...`), Build Provenance, ExternalSecrets, and default-deny NetworkPolicies |
| **Quality & Security Gate** | `pytest`, `mypy`, `pylint`, `bandit`, `ruff`, `interrogate`, `detect-secrets`, `shellcheck` | Dockerized (`wprotect-qa:py311`) | Isolated non-root container verification (`>=85%` coverage, Pylint `10.00/10`, `100%` docstrings) |

---

## 5-Phase Defense-in-Depth Architecture

```mermaid
flowchart TB
    subgraph P1["Phase 1: Read-Only Discovery"]
        S1["StepDiagnoseWorkspace<br/>Detect microservices & render 6-question protocol"]
    end

    subgraph P2["Phase 2: Deep AST & Asset Audit"]
        S2["StepAuditService<br/>TreeGuard SHA-256 + AST Compile vs External + Model & Secret Scan"]
    end

    subgraph P3["Phase 3: Isolated Parallel Assembly (<name>_protected/)"]
        S3["StepGenerateBundle<br/>Nuitka .so + WENCv2 AES-256-GCM + Ed25519 Manifest + Multi-Stage Dockerfile + K8s/ESO"]
    end

    subgraph P4["Phase 4: Honest Artifact & Parity Validation"]
        S4["StepValidateBundle<br/>Syntax, .so symbols, AEAD headers, YAML schemas & live HTTP parity"]
    end

    subgraph P5["Phase 5: Secret-Free Evidence Reporting"]
        S5["StepGenerateReports<br/>README_SECURITY.md + SECURITY_REPORT.md (NVIDIA Confidential Computing)"]
    end

    S1 --> S2 --> S3 --> S4 --> S5
```

<!-- WPIPE_FLOW_START -->
## 🦅 WPipe Execution Flow

### 🔄 DAG Flowchart
```mermaid
graph TD
    Start([Start]) --> Step_0
    Step_0["StepDiagnoseWorkspace (v1.0.0)<br/><i>wprotect, phase1, diagnose</i>"]
    Step_1["StepAuditService (v1.0.0)<br/><i>wprotect, phase2, audit</i>"]
    Step_0 --> Step_1
    Step_2["StepGenerateBundle (v1.0.0)<br/><i>wprotect, phase3, build</i>"]
    Step_1 --> Step_2
    Step_3["StepValidateBundle (v1.0.0)<br/><i>wprotect, phase4, validate</i>"]
    Step_2 --> Step_3
    Step_4["StepGenerateReports (v1.0.0)<br/><i>wprotect, phase5, report</i>"]
    Step_3 --> Step_4
    Step_4 --> End([End])

    style Start fill:#f3f4f6,stroke:#d1d5db,stroke-width:2px;
    style End fill:#f3f4f6,stroke:#d1d5db,stroke-width:2px;
    style Step_0 fill:#dbeafe,stroke:#3b82f6,stroke-width:2px;
    style Step_1 fill:#dbeafe,stroke:#3b82f6,stroke-width:2px;
    style Step_2 fill:#dbeafe,stroke:#3b82f6,stroke-width:2px;
    style Step_3 fill:#dbeafe,stroke:#3b82f6,stroke-width:2px;
    style Step_4 fill:#dbeafe,stroke:#3b82f6,stroke-width:2px;
```

### 📊 Technical Steps Specifications
| Step Name | Version | Timeout | Retries | Description | Tags |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `StepDiagnoseWorkspace` | 1.0.0 | 60s | 2 (delay: 0.1s) | Scan workspace read-only for Python microservices and render Phase 1 prompt | `wprotect`, `phase1`, `diagnose` |
| `StepAuditService` | 1.0.0 | 120s | 2 (delay: 0.1s) | Execute read-only Phase 2 AST, AI model, and credential audit under TreeGuard | `wprotect`, `phase2`, `audit` |
| `StepGenerateBundle` | 1.0.0 | 600s | 1 (delay: 0.2s) | Assemble isolated <service>_protected bundle, encrypt models, and sign manifest | `wprotect`, `phase3`, `build` |
| `StepValidateBundle` | 1.0.0 | 120s | 2 (delay: 0.1s) | Execute Phase 4 Python, Nuitka, AES-GCM, Docker, K8s, and parity validations | `wprotect`, `phase4`, `validate` |
| `StepGenerateReports` | 1.0.0 | 60s | 2 (delay: 0.1s) | Write secret-free README_SECURITY.md and honest SECURITY_REPORT.md matrix | `wprotect`, `phase5`, `report` |

---
*Generated by WPipe MCP by **wisrovi***
<!-- WPIPE_FLOW_END -->

---

## Core Security Capabilities

1. **Cryptographic Zero-Touch Source Guarantee (`TreeGuard`)**: Captures a full SHA-256 tree digest of the original microservice before auditing or building, blocks symlinks and `..` path traversal via `assert_safe_destination`, and aborts on any mutation.
2. **Selective Nuitka Native Compilation**: Compiles proprietary business logic, pipelines, and adapters to stripped Linux `.so` extensions while preserving heavy C++/CUDA packages (`torch`, `onnxruntime`, `insightface`, `ultralytics`, `wpostgresql`, `wmilvus`, `wredis`, etc.) as external runtime dependencies.
3. **O(1)-RAM Streaming `AES-256-GCM` Model Encryption (`WENC\x02`)**: Encrypts multi-GB models (`.onnx`, `.pt`, `.safetensors`, `.trt`, `.engine`, `.bin`, `.h5`, `.tflite`, `.pkl`) in authenticated chunks with unique 96-bit nonces (`base_nonce XOR chunk_index`) and per-chunk AAD binding `model_id` and chunk sequence.
4. **Zero-Disk Runtime Decryption (`SecureModelLoader`)**:
   - Enforces `RLIMIT_CORE=0` and Linux `prctl(PR_SET_DUMPABLE, 0)`.
   - Decrypts directly into memory (`bytearray` or anonymous RAM descriptor `os.memfd_create` under `/proc/self/fd/<fd>`) without touching `/tmp` or persistent disks.
   - Overwrites temporary buffers immediately via `ctypes.memset` inside `try ... finally` blocks, even on failure.
   - Thread-safe, extensible `ModelAdapterRegistry` supporting ONNX Runtime, InsightFace, PyTorch, Ultralytics YOLO, Hugging Face `safetensors`, and TensorFlow/Keras.
5. **Runtime Integrity & ESO Secret Validation**: Verifies `Ed25519`-signed `integrity_manifest.json` before serving requests, resolves secrets strictly from `/run/secrets/<KEY>` (External Secrets Operator + HashiCorp Vault) or environment variables, and installs a `SecretRedactingFilter` on Python loggers.
6. **Hardened Multi-Stage Containers, Supply Chain & Kubernetes**: Generates non-root (`UID/GID 65532`), `readOnlyRootFilesystem: true`, `capabilities.drop: ["ALL"]`, `seccompProfile: RuntimeDefault`, Cosign signing/verification scripts, `ExternalSecret` (`v1beta1`), and default-deny `NetworkPolicy` manifests.

---

## Project Layout (`src/wprotect`)

```text
wprotect/
├── src/wprotect/
│   ├── config/          # 1-class-per-file Pydantic configuration schemas
│   ├── dto/             # 1-class-per-file Pydantic DTO contracts
│   ├── states/          # 1-class-per-file WPipe @step implementations
│   ├── services/
│   │   ├── audit/       # Workspace scanner, AST classifier, model/secret detector
│   │   ├── crypto/      # Streaming WENCv2 AES-256-GCM, Ed25519 signing & CLI
│   │   ├── runtime/     # SecureModelLoader, memfd/zeroing guard, secret & integrity verifiers
│   │   ├── builder/     # Nuitka compiler, Dockerfile, Cosign scripts & K8s/ESO generators
│   │   ├── validation/  # Artifact validators & HTTP functional parity comparator
│   │   └── reporting/   # README_SECURITY.md & SECURITY_REPORT.md writers
│   ├── utils/           # TreeGuard, path boundary checks, redaction & safe subprocess runner
│   ├── pipelines.py     # Distinct WPipe Pipeline instances (full, diagnose, audit, build, validate)
│   ├── main.py          # Monitored WPipe entrypoint (ResourceMonitor + TaskTimer)
│   └── cli.py           # Click CLI (`wprotect diagnose|audit|protect|validate|encrypt-models`)
├── tests/               # Comprehensive pytest unit, concurrency, crypto & QA compliance suite
├── examples/            # Sample FastAPI microservice for isolated dry runs
├── run_tests_docker.sh  # Isolated non-root Docker test & QA runner
└── run_coverage.sh      # Dockerized pytest branch coverage gate (>= 85%)
```

---

## CLI & Python SDK Usage

### 1. CLI Commands

```bash
# Phase 1: Read-only workspace discovery
wprotect diagnose --workspace /path/to/microservices

# Phase 2: Read-only AST, AI model & secret audit
wprotect audit --source /path/to/microservices/embedding

# Standalone streaming AES-256-GCM model encryption
export MODEL_ENCRYPTION_KEY="<64-hex-char-256-bit-key>"
wprotect encrypt-models --source-dir ./models --output-dir ./models_enc --manifest ./models_enc/manifest.json

# Full 5-phase generation into parallel `<service>_protected/`
wprotect protect \
  --source /path/to/microservices/embedding \
  --hardware gpu \
  --harbor-url "<your_harbor_host>" \
  --harbor-project "<your_harbor_project>" \
  --cluster-secret-store "<your_cluster_secret_store>" \
  --namespace "<your_namespace>" \
  --version v1.0.0
```

### 2. Runtime In-Memory Model Loading

```python
from wprotect.services.runtime import SecureModelLoader

loader = SecureModelLoader(key_env_var="MODEL_ENCRYPTION_KEY")
session = loader.load_onnx(
    "/app/models/backbone.onnx.enc",
    model_id="backbone.onnx",
    providers=["CUDAExecutionProvider", "CPUExecutionProvider"],
)
```

---

## Running Unit Tests, Coverage, and Static QA (Dockerized Only)

All unit tests and static analysis tools execute strictly inside an isolated, non-root Docker container (`wprotect-qa:py311`) with `PYTHONDONTWRITEBYTECODE=1`:

```bash
# Execute unit tests inside Docker
./run_tests_docker.sh

# Execute branch coverage verification (>= 85% gate) inside Docker
./run_coverage.sh

# Execute full QA gate (Black, Isort, Ruff, Mypy --strict, Pylint >= 9.5, Bandit, Interrogate 100%, ShellCheck)
./run_tests_docker.sh --qa
```
