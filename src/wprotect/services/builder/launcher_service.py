"""Minimal Distroless Python launcher (`launcher/entrypoint.py`) template generator."""


def render_launcher_entrypoint(public_key_pem: str, service_port: int) -> str:
    """Generate the minimal Distroless Python launcher (`launcher/entrypoint.py`).

    Args:
        public_key_pem (str): Embedded Ed25519 PEM public key for manifest verification.
        service_port (int): Default TCP port when `SERVICE_PORT` is unset.

    Returns:
        str: Clean Python source code for `launcher/entrypoint.py`.
    """
    return "\n".join(
        [
            '"""Minimal hardened launcher verifying SHA-256/Ed25519 integrity before boot."""',
            "",
            "import importlib",
            "import os",
            "from pathlib import Path",
            "import sys",
            "",
            "import uvicorn",
            "",
            "from wprotect.services.runtime import (",
            "    apply_process_hardening,",
            "    load_and_validate_secrets,",
            "    verify_runtime_artifacts,",
            ")",
            "",
            f"EMBEDDED_PUBLIC_KEY_PEM: bytes = {public_key_pem.encode('utf-8')!r}",
            "",
            "",
            "def boot_protected_service() -> None:",
            '    """Verify integrity, enforce OS hardening, and start the compiled ASGI app."""',
            "    apply_process_hardening()",
            "    root_dir = Path('/app')",
            "    verify_runtime_artifacts(",
            "        root_dir / 'integrity_manifest.json',",
            "        root_dir / 'integrity_manifest.sig',",
            "        EMBEDDED_PUBLIC_KEY_PEM,",
            "        root_dir,",
            "    )",
            "    raw_req = os.environ.get('REQUIRED_SECRETS', '')",
            "    required = [key.strip() for key in raw_req.split(',') if key.strip()]",
            "    if required:",
            "        load_and_validate_secrets(required)",
            "    app_mod = importlib.import_module('compiled.application')",
            "    asgi_app = vars(app_mod).get('app')",
            "    if asgi_app is None:",
            "        raise RuntimeError('Module compiled.application does not expose app.')",
            f"    port = int(os.environ.get('SERVICE_PORT', '{service_port}'))",
            "    host = os.environ.get('SERVICE_HOST', '0.0.0.0')",
            "    uvicorn.run(asgi_app, host=host, port=port, reload=False, access_log=False)",
            "",
            "",
            "if __name__ == '__main__':",
            "    try:",
            "        boot_protected_service()",
            "    except Exception as exc:",
            "        sys.stderr.write(f'Protected startup aborted: {type(exc).__name__}\\n')",
            "        sys.exit(1)",
            "",
        ]
    )
