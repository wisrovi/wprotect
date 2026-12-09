"""Kubernetes ESO (`ClusterSecretStore`), NetworkPolicy, and RBAC manifest generator."""

from typing import Any

import yaml

from wprotect.config.protection_answers import ProtectionAnswers
from wprotect.dto.audit_report_dto import AuditReportDTO
from wprotect.services.builder.k8s_deployment_doc import build_deployment_manifest_doc


def _collect_secret_keys(audit: AuditReportDTO) -> list[str]:
    """Gather unique uppercase secret variable names required by the microservice.

    Args:
        audit (AuditReportDTO): Phase 2 audit report containing models and secret findings.

    Returns:
        list[str]: Sorted mandatory secret variable identifiers.
    """
    keys: set[str] = set()
    if audit.model_files:
        keys.add("MODEL_ENCRYPTION_KEY")
    for finding in audit.detected_secrets:
        keys.add(finding.variable_name.upper())
    if not keys:
        keys.add("API_SECRET_KEY")
    return sorted(keys)


def _build_external_secret_doc(
    answers: ProtectionAnswers, secret_keys: list[str]
) -> dict[str, Any]:
    """Build an ESO `ExternalSecret` referencing an existing `ClusterSecretStore`.

    Args:
        answers (ProtectionAnswers): Namespace, service name, and store reference.
        secret_keys (list[str]): Secret keys mapped from Vault / AWS SM / Azure KV.

    Returns:
        dict[str, Any]: Kubernetes `ExternalSecret` manifest dictionary.
    """
    svc = answers.resolved_service_name()
    remote_path = f"secret/data/{answers.k8s_namespace}/{svc}"
    data_mappings = [
        {
            "secretKey": key_name,
            "remoteRef": {"key": remote_path, "property": key_name},
        }
        for key_name in secret_keys
    ]
    return {
        "apiVersion": "external-secrets.io/v1beta1",
        "kind": "ExternalSecret",
        "metadata": {"name": f"{svc}-external-secret", "namespace": answers.k8s_namespace},
        "spec": {
            "refreshInterval": "1h",
            "secretStoreRef": {
                "kind": "ClusterSecretStore",
                "name": answers.cluster_secret_store,
            },
            "target": {
                "name": f"{svc}-secrets",
                "creationPolicy": "Owner",
                "deletionPolicy": "Retain",
            },
            "data": data_mappings,
        },
    }


def _build_network_policy_doc(answers: ProtectionAnswers) -> dict[str, Any]:
    """Build a restrictive Zero-Trust `NetworkPolicy` allowing only required ports.

    Args:
        answers (ProtectionAnswers): Namespace, service name, and exposed port.

    Returns:
        dict[str, Any]: Kubernetes `NetworkPolicy` manifest dictionary.
    """
    svc = answers.resolved_service_name()
    return {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {"name": f"{svc}-netpol", "namespace": answers.k8s_namespace},
        "spec": {
            "podSelector": {"matchLabels": {"app": svc}},
            "policyTypes": ["Ingress", "Egress"],
            "ingress": [
                {
                    "from": [{"podSelector": {}}],
                    "ports": [{"protocol": "TCP", "port": answers.service_port}],
                }
            ],
            "egress": [
                {"ports": [{"protocol": "UDP", "port": 53}, {"protocol": "TCP", "port": 53}]},
                {
                    "to": [{"podSelector": {}}],
                    "ports": [
                        {"protocol": "TCP", "port": 5432},
                        {"protocol": "TCP", "port": 19530},
                        {"protocol": "TCP", "port": 6379},
                        {"protocol": "TCP", "port": 9092},
                    ],
                },
            ],
        },
    }


def generate_k8s_manifests(
    answers: ProtectionAnswers,
    audit: AuditReportDTO,
    requires_gpu: bool,
) -> dict[str, str]:
    """Render all 7 hardened Kubernetes YAML files for `<service>_protected/k8s/`.

    Args:
        answers (ProtectionAnswers): Target namespace, `ClusterSecretStore`, and port.
        audit (AuditReportDTO): Phase 2 audit findings.
        requires_gpu (bool): Whether GPU scheduling resources are required.

    Returns:
        dict[str, str]: Mapping of filename (`deployment.yaml`, etc.) to YAML text.
    """
    svc = answers.resolved_service_name()
    ns = answers.k8s_namespace
    secret_keys = _collect_secret_keys(audit)

    docs: dict[str, dict[str, Any]] = {
        "namespace.yaml": {
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": {
                "name": ns,
                "labels": {"pod-security.kubernetes.io/enforce": "restricted"},
            },
        },
        "service-account.yaml": {
            "apiVersion": "v1",
            "kind": "ServiceAccount",
            "metadata": {"name": f"{svc}-sa", "namespace": ns},
            "automountServiceAccountToken": False,
        },
        "external-secret.yaml": _build_external_secret_doc(answers, secret_keys),
        "deployment.yaml": build_deployment_manifest_doc(answers, requires_gpu, secret_keys),
        "service.yaml": {
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {"name": f"{svc}-svc", "namespace": ns},
            "spec": {
                "type": "ClusterIP",
                "selector": {"app": svc},
                "ports": [{"name": "http", "port": answers.service_port, "targetPort": "http"}],
            },
        },
        "network-policy.yaml": _build_network_policy_doc(answers),
        "resource-quota.yaml": {
            "apiVersion": "v1",
            "kind": "ResourceQuota",
            "metadata": {"name": f"{svc}-quota", "namespace": ns},
            "spec": {"hard": {"pods": "10", "requests.cpu": "8", "requests.memory": "16Gi"}},
        },
    }
    return {fname: yaml.safe_dump(doc, sort_keys=False) for fname, doc in docs.items()}
