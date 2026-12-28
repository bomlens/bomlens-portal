# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The build worker in the Helm chart (worker.build): what the pod that runs
scanned projects' builds is given, and what it can reach."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from integrations.build_worker import protocol, server
from tests.integration.test_helm_bomlens_engine import (
    _ENGINE,
    _INPROCESS,
    HELM,
    _env,
    _named,
    _of,
    _render,
)

pytestmark = pytest.mark.skipif(HELM is None, reason="helm is not installed")

_POLICY = {"networkPolicy": {"enabled": True}}
#: Chart-wide settings an operator gives every workload of the portal.
_SHARED = {
    "env": {
        "extraEnv": {"HTTPS_PROXY": "http://proxy.example.com:3128"},
        "extraEnvFrom": [{"secretRef": {"name": "operator-secret"}}],
        "extraVolumes": [{"name": "shared", "secret": {"secretName": "shared"}}],
        "extraVolumeMounts": [{"name": "shared", "mountPath": "/shared"}],
    }
}


def _pod(docs: list[dict[str, Any]]) -> dict[str, Any]:
    pod: dict[str, Any] = _named(docs, "Deployment", "-worker-build")["spec"]["template"]["spec"]
    return pod


@pytest.mark.parametrize("engine", [_INPROCESS, _ENGINE], ids=["inprocess", "bomlens"])
def test_the_pod_gets_nothing_of_the_portals(engine: dict[str, Any], tmp_path: Path) -> None:
    docs = _render(tmp_path, engine, _POLICY, _SHARED)
    pod = _pod(docs)
    (container,) = pod["containers"]
    assert "envFrom" not in container
    env = _env(_named(docs, "Deployment", "-worker-build"))
    assert set(env) == {"APP_ENV", "LOG_LEVEL", "WORKSPACE_HOST_PATH", "WORKER_BUILD_JOB_SECONDS"}
    assert all(set(entry) == {"name", "value"} for entry in env.values())
    assert not set(env) & set(server.FORBIDDEN_SETTINGS)
    assert {v["name"] for v in pod["volumes"]} == {"home", "tmp", "workspace"}
    assert all(v["emptyDir"] == {} for v in pod["volumes"])
    assert pod["automountServiceAccountToken"] is False
    assert pod["enableServiceLinks"] is False


def test_the_container_meets_what_the_server_checks(tmp_path: Path) -> None:
    loose = {"worker": {"containerSecurityContext": {"readOnlyRootFilesystem": False}}}
    docs = _render(tmp_path, _INPROCESS, _POLICY, loose)
    pod = _pod(docs)
    (container,) = pod["containers"]
    assert container["securityContext"] == {
        "allowPrivilegeEscalation": False,
        "readOnlyRootFilesystem": True,
        "capabilities": {"drop": ["ALL"]},
    }
    assert container["command"] == ["python", "-s", "-m", "integrations.build_worker.server"]
    assert container["ports"][0]["containerPort"] == protocol.PORT
    assert container["readinessProbe"]["httpGet"]["path"] == protocol.STATUS_PATH
    assert not pod["shareProcessNamespace"]
    deployment = _named(docs, "Deployment", "-worker-build")["spec"]
    assert deployment["replicas"] == 1 and deployment["strategy"] == {"type": "Recreate"}


def test_only_the_scan_worker_can_connect_to_it(tmp_path: Path) -> None:
    docs = _render(tmp_path, _INPROCESS, _POLICY)
    policy = _named(docs, "NetworkPolicy", "-worker-build")["spec"]
    pod = _named(docs, "Deployment", "-worker-build")["spec"]["template"]["metadata"]["labels"]
    assert policy["podSelector"]["matchLabels"].items() <= pod.items()
    (rule,) = policy["ingress"]
    (peer,) = rule["from"]
    assert peer["podSelector"]["matchLabels"]["app.kubernetes.io/component"] == "worker-scan"
    assert rule["ports"] == [{"port": protocol.PORT, "protocol": "TCP"}]


def test_it_reaches_dns_and_the_internet_only(tmp_path: Path) -> None:
    docs = _render(tmp_path, _INPROCESS, _POLICY)
    egress = _named(docs, "NetworkPolicy", "-worker-build")["spec"]["egress"]
    assert len(egress) == 2
    assert egress[0]["to"][0]["podSelector"]["matchLabels"] == {"k8s-app": "kube-dns"}
    blocks = [peer["ipBlock"] for peer in egress[1]["to"]]
    private = {"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16"}
    assert private <= set(blocks[0]["except"])
    assert "fc00::/7" in blocks[1]["except"]


def test_the_scan_worker_knows_and_reaches_it(tmp_path: Path) -> None:
    docs = _render(tmp_path, _INPROCESS, _POLICY)
    service = _named(docs, "Service", "-worker-build")
    told = {
        d["metadata"]["name"]
        for d in _of(docs, "Deployment")
        if "WORKER_BUILD_URL" in _env(d)
    }
    assert {name.rpartition("trustedoss-")[2] for name in told} == {"worker-scan"}
    url = _env(_named(docs, "Deployment", "-worker-scan"))["WORKER_BUILD_URL"]["value"]
    assert url == f"http://{service['metadata']['name']}:{service['spec']['ports'][0]['port']}"
    egress = _named(docs, "NetworkPolicy", "-worker-scan")["spec"]["egress"]
    assert [
        rule["ports"]
        for rule in egress
        if rule["to"][0].get("podSelector", {}).get("matchLabels", {}).get(
            "app.kubernetes.io/component"
        )
        == "worker-build"
    ] == [[{"port": protocol.PORT, "protocol": "TCP"}]]


def test_its_own_settings_reach_it_alone(tmp_path: Path) -> None:
    own = {
        "worker": {
            "build": {
                "extraEnv": {"MVN_ARGS": "--settings /etc/bomlens-portal/registry/settings.xml"},
                "extraVolumes": [{"name": "registry", "secret": {"secretName": "registry"}}],
                "extraVolumeMounts": [
                    {
                        "name": "registry",
                        "mountPath": "/etc/bomlens-portal/registry",
                        "readOnly": True,
                    }
                ],
            }
        }
    }
    docs = _render(tmp_path, _INPROCESS, _POLICY, own)
    holders = [d["metadata"]["name"] for d in _of(docs, "Deployment") if "MVN_ARGS" in _env(d)]
    assert [name.rpartition("trustedoss-")[2] for name in holders] == ["worker-build"]
    assert "registry" in {v["name"] for v in _pod(docs)["volumes"]}


@pytest.mark.parametrize(
    ("values", "said"),
    [
        ({"networkPolicy": {"enabled": False}}, "networkPolicy.enabled=true"),
        ({**_POLICY, "worker": {"build": {"replicaCount": 2}}}, "replicaCount must be 1"),
        ({**_POLICY, "worker": {"build": {"enabled": False}}}, "worker.build.enabled=true"),
    ],
)
def test_values_that_cannot_work_are_refused_with_the_reason(
    values: dict[str, Any], said: str, tmp_path: Path
) -> None:
    with pytest.raises(RuntimeError, match=said):
        _render(tmp_path, _INPROCESS, values)


def test_the_engine_can_run_without_it(tmp_path: Path) -> None:
    docs = _render(tmp_path, _ENGINE, {"worker": {"build": {"enabled": False}}})
    assert not [d for d in docs if d["metadata"]["name"].endswith("-worker-build")]
    assert "WORKER_BUILD_URL" not in _env(_named(docs, "Deployment", "-worker-scan"))
