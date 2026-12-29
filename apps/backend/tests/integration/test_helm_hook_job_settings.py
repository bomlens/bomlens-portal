# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
The operator's extra settings reach every process that runs the portal's code,
the hook Jobs included.

The hook Jobs connect to the database, or check the settings that say how to,
before any Deployment exists. They take ``env.extraEnv`` and the extra volumes
like the pods, so one set of TLS settings covers all of them.

The workloads are found by their image, not listed by name, so a new one that
leaves the settings out fails here.
"""

from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
from typing import Any

import pytest

from tests.integration.test_helm_bomlens_engine import _ENGINE, _INPROCESS, _render
from tests.integration.test_helm_check_config_job import HELM

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(HELM is None, reason="helm binary not available"),
]

_EXTRA: dict[str, Any] = {
    "env": {
        "extraEnv": {"PGSSLMODE": "verify-full"},
        "extraEnvFrom": [{"secretRef": {"name": "operator-settings"}}],
        "extraVolumes": [{"name": "db-ca", "secret": {"secretName": "db-ca"}}],
        "extraVolumeMounts": [{"name": "db-ca", "mountPath": "/etc/db-ca.crt"}],
    }
}

_HOOK_JOBS = {"check-config", "migrate", "sca-verdict-check"}


def _portal_pods(docs: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Pod specs of the workloads that run a backend or worker image."""
    found = {}
    for doc in docs:
        if doc["kind"] not in ("Deployment", "StatefulSet", "Job", "CronJob"):
            continue
        spec = doc["spec"]["jobTemplate"]["spec"] if doc["kind"] == "CronJob" else doc["spec"]
        pod = spec["template"]["spec"]
        if "bomlens-portal-backend" in pod["containers"][0]["image"]:
            found[doc["metadata"]["name"].replace("t-trustedoss-", "")] = pod
    return found


def _render_upgrade(tmp_path: Path, *values: dict[str, Any]) -> dict[str, dict[str, Any]]:
    pods = _portal_pods(_render(tmp_path, *values))
    assert _HOOK_JOBS <= set(pods), sorted(pods)
    return pods


@pytest.mark.parametrize("engine", [_INPROCESS, _ENGINE], ids=["inprocess", "bomlens"])
def test_every_portal_workload_gets_the_extra_settings(
    tmp_path: Path, engine: dict[str, Any]
) -> None:
    pods = _render_upgrade(tmp_path, engine, _EXTRA)
    # It runs the build code of scanned projects, so it has worker.build only.
    build = str(pods.pop("worker-build"))
    assert not [part for part in ("PGSSLMODE", "operator-settings", "db-ca") if part in build]
    for name, pod in pods.items():
        (container,) = pod["containers"]
        env = {e["name"]: e.get("value") for e in container.get("env", [])}
        assert env.get("PGSSLMODE") == "verify-full", name
        assert {"secretRef": {"name": "operator-settings"}} in container.get("envFrom", []), name
        assert "db-ca" in {m["name"] for m in container.get("volumeMounts", [])}, name
        assert "db-ca" in {v["name"] for v in pod.get("volumes", [])}, name


def test_the_hook_jobs_are_unchanged_without_extra_settings(tmp_path: Path) -> None:
    pods = _render_upgrade(tmp_path, _INPROCESS)
    for name in _HOOK_JOBS:
        (container,) = pods[name]["containers"]
        assert "volumes" not in pods[name], name
        assert "volumeMounts" not in container, name
    for name in ("migrate", "sca-verdict-check"):
        (container,) = pods[name]["containers"]
        assert "envFrom" not in container, name
        assert [e["name"] for e in container["env"]] == ["DATABASE_URL_OWNER", "DATABASE_URL"]


@pytest.mark.parametrize("name", ["migrate", "sca-verdict-check"])
def test_an_extra_variable_does_not_replace_the_owner_address(tmp_path: Path, name: str) -> None:
    """Kubernetes takes the last of two entries with one name."""
    extra = {"env": {"extraEnv": {"DATABASE_URL_OWNER": "other", "DATABASE_URL": "other"}}}
    (container,) = _render_upgrade(tmp_path, _INPROCESS, extra)[name]["containers"]
    last = {e["name"]: e for e in container["env"]}
    for variable in ("DATABASE_URL_OWNER", "DATABASE_URL"):
        assert last[variable]["valueFrom"]["secretKeyRef"]["key"] == "DATABASE_URL_OWNER"


#: Hook Job to the Deployment that runs the same image.
_SAME_AS = {"migrate": "worker-default", "check-config": "backend", "sca-verdict-check": "backend"}

_UNSET_UID = {"runAsUser": None, "runAsGroup": None, "fsGroup": None}
_SECURITY_VALUES: dict[str, dict[str, Any]] = {
    "default": {},
    # OpenShift assigns the UID: the fixed one is taken out of the values.
    "arbitrary-uid": {
        "backend": {"podSecurityContext": _UNSET_UID},
        "worker": {"podSecurityContext": _UNSET_UID},
    },
    "removed": {
        "backend": {"podSecurityContext": None, "containerSecurityContext": None},
        "worker": {"podSecurityContext": None, "containerSecurityContext": None},
    },
    # The two components differ, so a Job that reads the wrong one shows.
    "per-component": {
        "backend": {"podSecurityContext": {"runAsUser": 2001}},
        "worker": {"podSecurityContext": {"runAsUser": 2002}},
    },
}


@pytest.mark.parametrize("values", _SECURITY_VALUES.values(), ids=_SECURITY_VALUES.keys())
def test_the_hook_jobs_run_with_the_security_context_of_their_image(
    tmp_path: Path, values: dict[str, Any]
) -> None:
    pods = _render_upgrade(tmp_path, _INPROCESS, values)
    for job, deployment in _SAME_AS.items():
        pod, reference = pods[job], pods[deployment]
        assert pod.get("securityContext") == reference.get("securityContext"), job
        expected = reference["containers"][0].get("securityContext")
        for container in pod.get("initContainers", []) + pod["containers"]:
            assert container.get("securityContext") == expected, (job, container["name"])


def test_the_hook_jobs_are_sealed_by_default(tmp_path: Path) -> None:
    pods = _render_upgrade(tmp_path, _INPROCESS)
    for job in _HOOK_JOBS:
        assert pods[job]["securityContext"]["runAsNonRoot"] is True, job
        for container in pods[job].get("initContainers", []) + pods[job]["containers"]:
            assert container["securityContext"]["readOnlyRootFilesystem"] is True, job


def _kind_check() -> Any:
    """The script chart-hooks-kind.yml reads its watch with."""
    path = Path(__file__).resolve().parents[4] / "tests" / "e2e" / "chart-hooks" / "check_hooks.py"
    spec = importlib.util.spec_from_file_location("check_hooks", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_kind_check_tells_a_good_release_from_a_bad_one(tmp_path: Path) -> None:
    check = _kind_check()
    jobs = [doc for doc in _render(tmp_path, _INPROCESS) if doc["kind"] == "Job"]
    # As a watch prints them: each Job before and after it succeeded.
    stream = "".join(
        json.dumps(job | {"status": status}, indent=4) + "\n"
        for job in jobs
        for status in ({"active": 1}, {"succeeded": 1})
    )
    seen = check.objects(stream + '{"kind": "Job", "metad')

    def problems(watched: list[dict[str, Any]], uid: int = 1000) -> list[str]:
        found: list[str] = check.problems(watched, "t-trustedoss-", uid, _HOOK_JOBS)
        return found

    assert problems(seen) == []
    assert problems(seen, uid=1000790000)
    assert problems([j for j in seen if not j["metadata"]["name"].endswith("-migrate")])
    assert problems([j for j in seen if j["status"].get("active")])
    writable = copy.deepcopy(seen)
    for job in writable:
        for container in job["spec"]["template"]["spec"].get("initContainers", []):
            container["securityContext"]["readOnlyRootFilesystem"] = False
    assert problems(writable)
