"""Hardened Kubernetes `Deployment` manifest builder (`65532:65532` + ReadOnly + ESO)."""

import posixpath
from typing import Any

from wprotect.config.protection_answers import ProtectionAnswers


def build_deployment_manifest_doc(
    answers: ProtectionAnswers,
    requires_gpu: bool,
    secret_keys: list[str],
) -> dict[str, Any]:
    """Construct a hardened Kubernetes `Deployment` dictionary for YAML serialization.

    Args:
        answers (ProtectionAnswers): Namespace, service name, port, and Harbor tag.
        requires_gpu (bool): Whether to request `nvidia.com/gpu: '1'` and runtimeClassName.
        secret_keys (list[str]): Secret names injected from the ESO target Secret.

    Returns:
        dict[str, Any]: Kubernetes `apps/v1` Deployment specification dictionary.
    """
    svc = answers.resolved_service_name()
    namespace = answers.k8s_namespace
    secret_name = f"{svc}-secrets"
    limits: dict[str, str] = {"cpu": "2000m", "memory": "4Gi"}
    requests: dict[str, str] = {"cpu": "250m", "memory": "512Mi"}
    if requires_gpu:
        limits["nvidia.com/gpu"] = "1"

    probe = {
        "httpGet": {"path": "/health", "port": answers.service_port},
        "timeoutSeconds": 5,
    }
    container_spec: dict[str, Any] = {
        "name": svc,
        "image": answers.image_reference(),
        "imagePullPolicy": "IfNotPresent",
        "ports": [{"name": "http", "containerPort": answers.service_port, "protocol": "TCP"}],
        "env": [
            {"name": "SERVICE_PORT", "value": str(answers.service_port)},
            {"name": "REQUIRED_SECRETS", "value": ",".join(secret_keys)},
        ],
        "envFrom": [{"secretRef": {"name": secret_name}}],
        "securityContext": {
            "runAsNonRoot": True,
            "runAsUser": 65532,
            "runAsGroup": 65532,
            "allowPrivilegeEscalation": False,
            "readOnlyRootFilesystem": True,
            "capabilities": {"drop": ["ALL"]},
            "seccompProfile": {"type": "RuntimeDefault"},
        },
        "resources": {"requests": requests, "limits": limits},
        "volumeMounts": [
            {"name": "tmp-ram", "mountPath": posixpath.join("/", "tmp")},
            {"name": "eso-secrets", "mountPath": "/run/secrets", "readOnly": True},
        ],
        "startupProbe": {**probe, "failureThreshold": 12, "periodSeconds": 5},
        "readinessProbe": {**probe, "initialDelaySeconds": 5, "periodSeconds": 10},
        "livenessProbe": {**probe, "initialDelaySeconds": 15, "periodSeconds": 20},
    }

    pod_spec: dict[str, Any] = {
        "serviceAccountName": f"{svc}-sa",
        "automountServiceAccountToken": False,
        "terminationGracePeriodSeconds": 30,
        "securityContext": {
            "runAsNonRoot": True,
            "runAsUser": 65532,
            "runAsGroup": 65532,
            "fsGroup": 65532,
            "seccompProfile": {"type": "RuntimeDefault"},
        },
        "containers": [container_spec],
        "volumes": [
            {"name": "tmp-ram", "emptyDir": {"medium": "Memory", "sizeLimit": "256Mi"}},
            {"name": "eso-secrets", "secret": {"secretName": secret_name}},
        ],
    }
    if requires_gpu:
        pod_spec["runtimeClassName"] = "nvidia"

    return {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {"name": svc, "namespace": namespace, "labels": {"app": svc}},
        "spec": {
            "replicas": 1,
            "selector": {"matchLabels": {"app": svc}},
            "template": {"metadata": {"labels": {"app": svc}}, "spec": pod_spec},
        },
    }
