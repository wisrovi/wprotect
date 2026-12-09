"""Supply-chain automation generators (`encrypt_models.py`, build, Cosign sign, verify)."""

from wprotect.config.protection_answers import ProtectionAnswers


def render_encrypt_models_tool() -> str:
    """Render `tools/encrypt_models.py` delegating to the `wprotect` AEAD CLI engine.

    Returns:
        str: Executable Python CLI wrapper source code.
    """
    return "\n".join(
        [
            '"""CLI wrapper for AES-256-GCM model encryption and verification."""',
            "",
            "from wprotect.services.crypto.encrypt_cli import main",
            "",
            "",
            "if __name__ == '__main__':",
            "    main()",
            "",
        ]
    )


def render_compile_and_build_script(answers: ProtectionAnswers) -> str:
    """Render `tools/compile_and_build.sh` for isolated Nuitka + Docker builds.

    Args:
        answers (ProtectionAnswers): Service version and Harbor image reference.

    Returns:
        str: ShellCheck-compliant Bash script source.
    """
    img_ref = answers.image_reference()
    return "\n".join(
        [
            "#!/usr/bin/env bash",
            "set -euo pipefail",
            "",
            'SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"',
            f'IMAGE_REF="${{IMAGE_REF:-{img_ref}}}"',
            "",
            'echo "[1/2] Building hardened multi-stage container: ${IMAGE_REF}"',
            'docker build --pull --no-cache -t "${IMAGE_REF}" "${SCRIPT_DIR}"',
            "",
            'echo "[2/2] Verifying non-root UID 65532 configuration"',
            'CFG_USER="$(docker image inspect "${IMAGE_REF}" --format "{{.Config.User}}")"',
            'if [[ "${CFG_USER}" != "65532:65532" && "${CFG_USER}" != "65532" ]]; then',
            '    echo "ERROR: Container image user is ${CFG_USER}, expected 65532:65532" >&2',
            "    exit 1",
            "fi",
            'echo "Build completed cleanly: ${IMAGE_REF}"',
            "",
        ]
    )


def render_build_and_sign_script(answers: ProtectionAnswers) -> str:
    """Render `tools/build_and_sign.sh` for Harbor push, SBOM, CVE scan, and `@sha256` Cosign.

    Args:
        answers (ProtectionAnswers): Harbor URL, project, service name, and version.

    Returns:
        str: ShellCheck-compliant Bash supply-chain pipeline script.
    """
    img_ref = answers.image_reference()
    return "\n".join(
        [
            "#!/usr/bin/env bash",
            "set -euo pipefail",
            "",
            'SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"',
            f'IMAGE_REF="${{1:-{img_ref}}}"',
            'SIGN_MODE="${COSIGN_SIGN_MODE:-key}"',
            "",
            "for bin in docker syft trivy cosign; do",
            '    if ! command -v "${bin}" >/dev/null 2>&1; then',
            '        echo "ERROR: Required supply-chain tool missing: ${bin}" >&2',
            "        exit 1",
            "    fi",
            "done",
            "",
            'if [[ "${SIGN_MODE}" == "key" && -z "${COSIGN_KEY:-}" ]]; then',
            '    echo "ERROR: Set COSIGN_KEY or COSIGN_SIGN_MODE=keyless" >&2',
            "    exit 1",
            "fi",
            "",
            'bash "${SCRIPT_DIR}/tools/compile_and_build.sh"',
            'mkdir -p "${SCRIPT_DIR}/artifacts"',
            'syft "${IMAGE_REF}" -o spdx-json="${SCRIPT_DIR}/artifacts/sbom.spdx.json"',
            'trivy image --severity HIGH,CRITICAL --exit-code 1 "${IMAGE_REF}"',
            'docker push "${IMAGE_REF}"',
            "",
            'FMT="{{index .RepoDigests 0}}"',
            'REPO_DIGEST="$(docker image inspect "${IMAGE_REF}" --format "${FMT}")"',
            'if [[ "${REPO_DIGEST}" != *"@sha256:"* ]]; then',
            '    echo "ERROR: Failed to resolve immutable @sha256 digest for ${IMAGE_REF}" >&2',
            "    exit 1",
            "fi",
            "",
            'if [[ "${SIGN_MODE}" == "keyless" ]]; then',
            '    cosign sign --yes "${REPO_DIGEST}"',
            '    cosign verify "${REPO_DIGEST}" \\',
            '        --certificate-identity "${COSIGN_CERT_IDENTITY:?Set COSIGN_CERT_IDENTITY}" \\',
            '        --certificate-oidc-issuer "${COSIGN_OIDC_ISSUER:?Set COSIGN_OIDC_ISSUER}"',
            "else",
            '    : "${COSIGN_PASSWORD:?Set COSIGN_PASSWORD in environment before signing}"',
            '    cosign sign --yes --key "${COSIGN_KEY}" "${REPO_DIGEST}"',
            '    cosign verify --key "${COSIGN_PUB_KEY:?Set COSIGN_PUB_KEY}" "${REPO_DIGEST}"',
            "fi",
            'echo "Signed immutable image digest: ${REPO_DIGEST}"',
            "",
        ]
    )


def render_verify_image_script(answers: ProtectionAnswers) -> str:
    """Render standalone `tools/verify_image.sh` for pre-deployment admission checks.

    Args:
        answers (ProtectionAnswers): Harbor image configuration.

    Returns:
        str: ShellCheck-compliant Bash image signature and hygiene verifier.
    """
    img_ref = answers.image_reference()
    return "\n".join(
        [
            "#!/usr/bin/env bash",
            "set -euo pipefail",
            "",
            f'TARGET_DIGEST="${{1:-{img_ref}}}"',
            'SIGN_MODE="${COSIGN_SIGN_MODE:-key}"',
            "",
            'if [[ "${SIGN_MODE}" == "keyless" ]]; then',
            '    cosign verify "${TARGET_DIGEST}" \\',
            '        --certificate-identity "${COSIGN_CERT_IDENTITY:?Set COSIGN_CERT_IDENTITY}" \\',
            '        --certificate-oidc-issuer "${COSIGN_OIDC_ISSUER:?Set COSIGN_OIDC_ISSUER}"',
            "else",
            '    cosign verify --key "${COSIGN_PUB_KEY:?Set COSIGN_PUB_KEY}" "${TARGET_DIGEST}"',
            "fi",
            'echo "Signature verification succeeded for ${TARGET_DIGEST}"',
            "",
        ]
    )
