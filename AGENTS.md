# wprotect - Architectural & Governance Specification

> **Author**: WILLIAM R. (AI Leader & Solutions Architect at eCaptureDtech)
> **Package**: `wprotect` (Corporate W-Libraries Suite)
> **Framework Base**: WPipe, Cryptography (AES-256-GCM / Ed25519), Nuitka, Pydantic v2

## 1. Core Architectural Mandates

1. **Zero-Touch Source Guarantee**: Never mutate, delete, or create files in the target microservice directory. Every generated artifact belongs strictly inside `<service_name>_protected/`.
2. **Official `wpipe-mcp` Layout (`src/wprotect/`)**:
   - `config/` & `dto/`: All `pydantic.BaseModel` classes (strictly 1 class per file).
   - `states/`: All `@step` classes (strictly 1 class per file, zero closures).
   - `services/`: Decoupled cryptographic, runtime, audit, build, validation, and reporting engines.
   - `utils/`: Pure stateless helper functions (`<= 200` lines per file).
   - `pipelines.py`: Distinct named `Pipeline` instances with inline `.set_steps([...])` and `tracking_db`.
   - `main.py`: Monitored execution using `ResourceMonitor` and `TaskTimer`.
3. **17 `wpipe-mcp` Quality Rules**:
   - 100% English across code, docstrings, comments, logs, and documentation.
   - 100% Google-style docstrings (`Args:`, `Returns:`, `Raises:`, `Attributes:`).
   - Full `mypy --strict` typing, `pylint >= 9.5/10`, `<= 200` lines per source file.
   - Zero `hasattr` / `getattr`, zero nested functions, zero compliance bypass comments (`# noqa`, `# nosec`, `# type: ignore`, `# pylint: disable`), zero `__pycache__` / `.pyc` artifacts.
   - Dockerized `pytest` execution (`./run_tests_docker.sh` and `./run_coverage.sh`) maintaining `>= 85%` coverage.
