<p align="center">
  <a href="https://pypi.org/project/wprotect/"><img src="https://img.shields.io/pypi/v/wprotect?style=for-the-badge&logo=pypi&color=3b82f6" alt="PyPI version" /></a>
  <a href="https://pypi.org/project/wprotect/"><img src="https://img.shields.io/pypi/dm/wprotect?style=for-the-badge&color=10b981" alt="PyPI Downloads" /></a>
  <a href="https://pypi.org/project/wprotect/"><img src="https://img.shields.io/pypi/pyversions/wprotect?style=for-the-badge&logo=python&color=ffd343&logoColor=black" alt="Python Versions" /></a>
  <a href="https://linkedin.com/in/wisrovi-rodriguez"><img src="https://img.shields.io/badge/LinkedIn-0077B5?style=for-the-badge&logo=linkedin&logoColor=white" alt="LinkedIn" /></a>
  <a href="https://wisrovi.dev"><img src="https://img.shields.io/badge/Author-wisrovi.dev-111827?style=for-the-badge&logo=google-chrome&logoColor=white" alt="Portal" /></a>
  <a href="https://orcid.org/0009-0005-0710-1861"><img src="https://img.shields.io/badge/ORCID-0009--0005--0710--1861-A6CE39?style=for-the-badge&logo=orcid&logoColor=white" alt="ORCID" /></a>
  <a href="https://opensource.org/licenses/MIT"><img src="https://img.shields.io/badge/License-MIT-yellow.svg?style=for-the-badge" alt="License" /></a>
</p>

# 🛡️ WProtect: AI Microservice IP-Protection & DevSecOps Hardening Platform

**Zero-touch native compilation, streaming AES-256-GCM model encryption, and Kubernetes runtime hardening for Python AI microservices.**

`wprotect` is a Python library, runtime SDK, and CLI platform that transforms existing Python AI microservices (FastAPI, Flask, Uvicorn, Gunicorn, and background workers) into hardened, cryptographically verifiable, parallel `<service>_protected/` deployment bundles **without modifying a single byte of your original source tree**.

---

## 📑 Table of Contents

- [📦 Installation](#-installation)
- [🛠️ Key Technologies and Libraries](#️-key-technologies-and-libraries)
- [🏛️ How the 5-Phase Pipeline Works](#️-how-the-5-phase-pipeline-works)
- [📂 What Your Project Looks Like After Protection](#-what-your-project-looks-like-after-protection)
- [💻 CLI Usage Guide](#-cli-usage-guide)
- [🐍 Python SDK Examples](#-python-sdk-examples)
- [🔒 Core Security Guarantees](#-core-security-guarantees)
- [🧪 Running Unit Tests, Coverage, and Static QA (Dockerized Only)](#-running-unit-tests-coverage-and-static-qa-dockerized-only)

It solves three critical production security problems in a single automated workflow:

1. **Source Code & IP Protection**: Selectively compiles proprietary Python business logic into stripped native Linux `.so` extensions via **Nuitka**, while keeping heavy C++/CUDA dependencies (`torch`, `onnxruntime`, `insightface`, `ultralytics`, etc.) external.
2. **AI Model Weight Confidentiality**: Encrypts multi-GB model files (`.onnx`, `.pt`, `.safetensors`, `.trt`, `.engine`, `.bin`, `.h5`, `.tflite`, `.pkl`) with streaming **O(1)-RAM `AES-256-GCM` (`WENC\x02`)** and decrypts them strictly in RAM (`bytearray` / Linux `memfd_create`) with automatic memory wiping — never touching disk or `/tmp`.
3. **Zero-Trust Container & Kubernetes Hardening**: Generates non-root (`UID/GID 65532`) multi-stage Dockerfiles, `Ed25519`-signed integrity manifests, Cosign supply-chain scripts, External Secrets Operator (ESO + Vault) manifests, and default-deny Kubernetes `NetworkPolicy` definitions.

---

## 📦 Installation

```bash
# Runtime SDK + AES-256-GCM / Ed25519 crypto primitives
pip install wprotect

# Full CLI & 5-phase bundle builder (includes Click, PyYAML, Jinja2, WPipe, Loguru)
pip install "wprotect[build]"

# Development & QA tooling
pip install "wprotect[build,dev]"
```

---

## 🛠️ Key Technologies and Libraries

| Category | Library / Tool | Role in `wprotect` |
| :--- | :--- | :--- |
| **Pipeline Engine** | `wpipe` (`>=2.5.0`) | Declarative `@step` orchestration, `ResourceMonitor`, `TaskTimer`, and SQLite tracking |
| **Execution Decorators** | `wdecorators` (`>=1.2.0`) | Deterministic execution timing and observability wrappers |
| **Cryptography (AEAD & Signing)** | `cryptography` (`>=42.0.0`) | Streaming chunked `AES-256-GCM` (`WENC\x02`) model encryption & `Ed25519` manifest signing |
| **Typed Contracts** | `pydantic` (`>=2.6.0`) | Strict 1-class-per-file DTOs and configuration schemas (`ProtectionAnswers`, `RuntimeSecurityConfig`) |
| **Native Compilation** | `nuitka` + `gcc` + `patchelf` | Selective compilation of proprietary Python logic into stripped native `.so` extensions |
| **CLI & Templating** | `click`, `PyYAML`, `Jinja2` | Operator CLI (`wprotect`, `wprotect-encrypt`) and Kubernetes/ESO manifest rendering |
| **Structured Logging** | `loguru` | Structured pipeline telemetry paired with automatic credential redaction (`SecretRedactingFilter`) |
| **Supply Chain & K8s Security** | `Cosign`, `ESO`, `Vault`, `Kyverno` | Image signing (`image@sha256:...`), `ExternalSecret` (`v1beta1`), and default-deny `NetworkPolicy` |
| **Quality & Security Gate** | `pytest`, `mypy`, `pylint`, `bandit`, `ruff`, `interrogate`, `detect-secrets` | Isolated non-root Docker verification (`>=85%` branch coverage, strict typing) |

---

## 🏛️ How the 5-Phase Pipeline Works

```text
+-----------------------------------------------------------------------------+
| Phase 1: Read-Only Discovery (StepDiagnoseWorkspace)                        |
|   Scans workspace for Python microservices & renders configuration prompts  |
+-----------------------------------------------------------------------------+
                                      |
                                      v
+-----------------------------------------------------------------------------+
| Phase 2: Deep AST & Asset Audit (StepAuditService)                          |
|   TreeGuard SHA-256 baseline + AST Compile vs External classification       |
|   + AI model discovery + hardcoded secret/credential scanning               |
+-----------------------------------------------------------------------------+
                                      |
                                      v
+-----------------------------------------------------------------------------+
| Phase 3: Isolated Parallel Assembly (StepGenerateBundle)                    |
|   Assembles <service>_protected/ with Nuitka .so + WENCv2 .enc models       |
|   + Ed25519 integrity_manifest.json + Multi-stage Dockerfile + K8s/ESO      |
+-----------------------------------------------------------------------------+
                                      |
                                      v
+-----------------------------------------------------------------------------+
| Phase 4: Honest Artifact & Parity Validation (StepValidateBundle)           |
|   Validates Python syntax, .so symbols, AEAD headers, K8s YAML schemas,     |
|   TreeGuard source immutability, and optional live HTTP parity              |
+-----------------------------------------------------------------------------+
                                      |
                                      v
+-----------------------------------------------------------------------------+
| Phase 5: Secret-Free Evidence Reporting (StepGenerateReports)               |
|   Generates README_SECURITY.md (runbook) & SECURITY_REPORT.md (compliance)  |
+-----------------------------------------------------------------------------+
```

| Step Name | Timeout | Retries | Responsibility |
| :--- | :--- | :--- | :--- |
| `StepDiagnoseWorkspace` | `60s` | `2` | Scan workspace read-only for Python microservices and render Phase 1 questionnaire |
| `StepAuditService` | `120s` | `2` | Execute read-only Phase 2 AST, AI model, and credential audit under `TreeGuard` |
| `StepGenerateBundle` | `600s` | `1` | Assemble isolated `<service>_protected/` bundle, encrypt models, and sign manifest |
| `StepValidateBundle` | `120s` | `2` | Execute Phase 4 Python, Nuitka, `AES-GCM`, Docker, K8s, and HTTP parity checks |
| `StepGenerateReports` | `60s` | `2` | Write secret-free `README_SECURITY.md` and honest `SECURITY_REPORT.md` matrix |

---

## 📂 What Your Project Looks Like After Protection

`wprotect` **never modifies your original service directory**. `TreeGuard` hashes the entire original tree before starting and aborts immediately if any file is mutated. Instead, it creates a sibling `<service>_protected/` directory ready for isolated builds and Kubernetes deployment:

```text
workspace/
├── my_ai_service/                     # [UNTOUCHED] Verified read-only via TreeGuard SHA-256
│   ├── main.py
│   ├── requirements.txt
│   └── models/
│       └── detector.onnx
│
└── my_ai_service_protected/           # [GENERATED] Hardened, verifiable deployment bundle
    ├── src/
    │   ├── compiled/                  # Stripped native Nuitka .so extensions (proprietary code)
    │   │   └── application.cpython-311-x86_64-linux-gnu.so
    │   └── security/                  # Runtime security modules packaged for the target container
    ├── launcher/
    │   └── entrypoint.py              # Hardened boot sequence:
    │                                  #   1. Disables core dumps (RLIMIT_CORE=0, PR_SET_DUMPABLE=0)
    │                                  #   2. Verifies Ed25519 integrity_manifest.sig
    │                                  #   3. Loads secrets from /run/secrets/* or env
    │                                  #   4. Starts Uvicorn / service entrypoint
    ├── models/
    │   └── detector.onnx.enc          # Chunked AES-256-GCM (WENC\x02) encrypted model weights
    ├── integrity_manifest.json        # SHA-256 digests of .so, .enc, and launcher/entrypoint.py
    ├── integrity_manifest.sig         # Ed25519 cryptographic signature over integrity_manifest.json
    ├── Dockerfile                     # Multi-stage build, non-root UID/GID 65532, read-only rootfs
    ├── .dockerignore                  # Excludes .stage_src/, *.key, .env, .git/ from Docker context
    ├── requirements-build.txt         # Build-stage dependencies (Nuitka, cryptography, pydantic)
    ├── requirements-runtime.txt       # Strictly == pinned runtime dependencies (dev tools stripped)
    ├── tools/
    │   ├── encrypt_models.py          # Standalone model encryption helper
    │   ├── compile_and_build.sh       # Builds Nuitka binaries + hardened container image
    │   ├── build_and_sign.sh          # Builds, pushes, and signs image with Cosign
    │   └── verify_image.sh            # Verifies Cosign image signature before deployment
    ├── k8s/
    │   ├── namespace.yaml             # Target Kubernetes namespace
    │   ├── service-account.yaml       # Least-privilege ServiceAccount
    │   ├── external-secret.yaml       # ExternalSecrets (v1beta1) pulling keys from Vault
    │   ├── deployment.yaml            # Hardened Pod spec (non-root, drop ALL caps, RuntimeDefault)
    │   ├── service.yaml               # ClusterIP Service
    │   ├── network-policy.yaml        # Default-deny ingress/egress NetworkPolicy
    │   └── resource-quota.yaml        # Namespace CPU/Memory/GPU ResourceQuota
    ├── README_SECURITY.md             # Secret-free operational runbook for SecOps/SRE
    └── SECURITY_REPORT.md             # Honest audit, artifact proofs, and compliance matrix
```

---

## 💻 CLI Usage Guide

### 1. Discover Microservices (Phase 1)

```bash
wprotect diagnose --workspace /path/to/microservices
```

### 2. Audit AST, Models & Secrets Read-Only (Phase 2)

Inspects which modules will be compiled vs kept external, detects model artifacts, and flags potential hardcoded secrets:

```bash
wprotect audit --source /path/to/microservices/embedding
```

### 3. Generate a 256-Bit Key & Encrypt Models Standalone (`WENC\x02`)

```bash
# Generate a cryptographically random 64-hex-char AES-256 key
python3 -c "from wprotect.services.crypto import generate_aes_key_hex; print(generate_aes_key_hex())"

# Export key and encrypt all models in a directory
export MODEL_ENCRYPTION_KEY="<64-hex-char-256-bit-key>"
wprotect encrypt-models \
  --source-dir ./models \
  --output-dir ./models_enc \
  --manifest ./models_enc/manifest.json
```

### 4. Protect an Entire Microservice (Full 5-Phase Workflow)

```bash
export MODEL_ENCRYPTION_KEY="<64-hex-char-256-bit-key>"

wprotect protect \
  --source /path/to/microservices/embedding \
  --nuitka-tier standard \
  --hardware gpu \
  --harbor-url "<harbor-host>" \
  --harbor-project "<harbor-project>" \
  --cluster-secret-store "<cluster-secret-store>" \
  --namespace "<your-namespace>" \
  --version v1.0.0 \
  --port 8000 \
  --compile-now
```

### 5. Validate Bundle & Compare Live HTTP Parity (Phase 4)

Verify artifacts locally and optionally compare responses between the original service and the protected binary deployment:

```bash
wprotect validate \
  --source /path/to/microservices/embedding \
  --protected-dir /path/to/microservices/embedding_protected \
  --original-url http://localhost:8001 \
  --protected-url http://localhost:8002
```

---

## 🐍 Python SDK Examples

### 1. In-Memory Decryption & Model Loading (`SecureModelLoader`)

`SecureModelLoader` decrypts `.enc` models directly in RAM (`bytearray` or kernel `os.memfd_create`) and immediately zeroes temporary buffers via `ctypes.memset` inside `try ... finally` blocks.

#### Load from ESO `/run/secrets/` or Environment Variable

```python
from wprotect.services.runtime import SecureModelLoader, apply_process_hardening

# Enforce RLIMIT_CORE=0 and Linux prctl(PR_SET_DUMPABLE, 0)
apply_process_hardening()

# Reads MODEL_ENCRYPTION_KEY from /run/secrets/MODEL_ENCRYPTION_KEY or os.environ
loader = SecureModelLoader.from_runtime_config()

# ONNX Runtime (CPU or CUDA)
onnx_session = loader.load_onnx_session(
    "backbone.onnx.enc",
    providers=["CUDAExecutionProvider", "CPUExecutionProvider"],
    expected_model_id="backbone.onnx",
)

# InsightFace (multiple ONNX models at once)
face_sessions = loader.load_insightface_sessions(
    ["det_10g.onnx.enc", "glintr100.onnx.enc"],
    providers=["CUDAExecutionProvider", "CPUExecutionProvider"],
)

# Zero the retained master key buffer on shutdown
loader.close()
```

#### Load PyTorch, Ultralytics YOLO, Hugging Face `safetensors`, or Keras

```python
from pathlib import Path
from wprotect.services.runtime import SecureModelLoader

loader = SecureModelLoader(
    models_dir=Path("/app/models"),
    encryption_key="<64-hex-char-256-bit-key>",
)

# PyTorch checkpoint (safe tensor-only deserialization by default)
state_dict = loader.load_pytorch_checkpoint(
    "classifier.pt.enc",
    map_location="cpu",
    weights_only=True,
)

# Ultralytics YOLO via anonymous RAM memfd_create (/proc/self/fd/<fd>)
yolo_model = loader.load_ultralytics_yolo("face_detector.pt.enc", task="detect")

# Hugging Face safetensors
tensors = loader.load_safetensors("encoder.safetensors.enc", backend="torch")

# TensorFlow / Keras weights into an existing model architecture
# loader.load_keras_weights("weights.h5.enc", keras_model=my_model)

loader.close()
```

#### Use the Raw Decrypted RAM Buffer Directly

```python
from pathlib import Path
from wprotect.services.runtime import SecureModelLoader

loader = SecureModelLoader(
    models_dir=Path("/app/models"),
    encryption_key="<64-hex-char-256-bit-key>",
)

with loader.decrypted_buffer("custom_weights.bin.enc", expected_model_id="custom_weights.bin") as buf:
    # `buf` is a mutable bytearray in RAM; automatically zeroed when exiting the `with` block
    model_size_bytes = len(buf)
```

### 2. Streaming `AES-256-GCM` (`WENC\x02`) Encryption & Header Inspection

```python
from pathlib import Path
from wprotect.services.crypto import (
    decrypt_to_bytearray,
    encrypt_file,
    generate_aes_key_hex,
    inspect_encrypted_header,
)

key_hex = generate_aes_key_hex()

# Encrypt a multi-GB model in O(1) RAM chunks
manifest_entry = encrypt_file(
    source_path=Path("./models/detector.onnx"),
    dest_path=Path("./models_enc/detector.onnx.enc"),
    key=key_hex,
    model_id="detector.onnx",
    source_rel_path="detector.onnx",
    encrypted_rel_path="models/detector.onnx.enc",
)

# Inspect binary WENCv2 header without decrypting payload
header = inspect_encrypted_header(Path("./models_enc/detector.onnx.enc"))

# Decrypt in RAM and verify AAD model_id
plain_buf = decrypt_to_bytearray(
    Path("./models_enc/detector.onnx.enc"),
    key=key_hex,
    expected_model_id="detector.onnx",
)
```

### 3. `Ed25519` Manifest Signing & Runtime Integrity Verification

```python
from pathlib import Path
from wprotect.services.crypto import generate_ed25519_keypair
from wprotect.services.runtime import create_signed_runtime_manifest, verify_runtime_artifacts

private_pem, public_pem = generate_ed25519_keypair()

manifest_bytes, sig_b64 = create_signed_runtime_manifest(
    bundle_dir=Path("./my_ai_service_protected"),
    relative_files=["launcher/entrypoint.py", "models/detector.onnx.enc"],
    private_key_pem=private_pem,
    metadata={"service": "my-ai-service", "version": "v1.0.0"},
)

# At container startup (raises IntegrityTamperError on any mismatch)
verify_runtime_artifacts(
    bundle_dir=Path("./my_ai_service_protected"),
    manifest_bytes=manifest_bytes,
    signature_b64=sig_b64,
    public_key_pem=public_pem,
)
```

### 4. Programmatic 5-Phase Protection via Python

```python
from pathlib import Path
from wprotect.config.protection_answers import ProtectionAnswers
from wprotect.main import run_monitored_protection

answers = ProtectionAnswers(
    source_dir=Path("/path/to/microservices/embedding"),
    nuitka_tier="standard",
    hardware_target="gpu",
    harbor_url="<harbor-host>",
    harbor_project="<harbor-project>",
    cluster_secret_store="<cluster-secret-store>",
    k8s_namespace="<your-namespace>",
    service_version="v1.0.0",
    service_port=8000,
    allow_overwrite=True,
)

result = run_monitored_protection(
    {
        "workspace_dir": "/path/to/microservices",
        "answers": answers,
        "encryption_key_hex": "<64-hex-char-256-bit-key>",
        "execute_compile": True,
    }
)
print("Security report:", result["security_report_path"])
```

---

## 🔒 Core Security Guarantees

- **Zero-Touch Source Guarantee (`TreeGuard`)**: Captures a full SHA-256 tree digest of the original microservice before auditing or building, blocks symlinks and `..` path traversal via `assert_safe_destination`, and aborts on any mutation.
- **O(1)-RAM Chunked AEAD (`WENC\x02`)**: Encrypts models in authenticated chunks with unique 96-bit nonces (`base_nonce XOR chunk_index`) and per-chunk AAD binding `model_id` and chunk sequence.
- **Zero-Disk Runtime Decryption**: Enforces `RLIMIT_CORE=0` and `prctl(PR_SET_DUMPABLE, 0)`, decrypts into RAM or `os.memfd_create`, and wipes buffers with `ctypes.memset` even on error.
- **Secret Hygiene**: Resolves secrets strictly from `/run/secrets/<KEY>` (ESO + Vault) or environment variables, and installs `SecretRedactingFilter` on Python loggers.
- **Hardened Kubernetes Supply Chain**: Non-root `UID/GID 65532`, `readOnlyRootFilesystem: true`, `capabilities.drop: ["ALL"]`, `seccompProfile: RuntimeDefault`, Cosign image verification, `ExternalSecret` (`v1beta1`), and default-deny `NetworkPolicy`.

---

## 🧪 Running Unit Tests, Coverage, and Static QA (Dockerized Only)

All unit tests and static analysis tools run strictly inside an isolated, non-root Docker container (`wprotect-qa:py311`) with `PYTHONDONTWRITEBYTECODE=1`:

```bash
# Execute unit tests inside Docker
./run_tests_docker.sh

# Execute branch coverage verification (>= 85% gate) inside Docker
./run_coverage.sh

# Execute full QA gate (Black, Isort, Ruff, Mypy --strict, Pylint, Bandit, Interrogate, ShellCheck)
./run_tests_docker.sh --qa
```
