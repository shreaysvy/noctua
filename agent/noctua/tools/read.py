"""Typed R0 read tools and LiveClusterBackend (kubernetes + Prometheus HTTP)."""

from __future__ import annotations

import os
from typing import Any

import httpx

from noctua.budget import IncidentBudget
from noctua.killswitch import KillSwitch
from noctua.tools.interface import ClusterBackend, ToolExecutionError


def read_pods(
    backend: ClusterBackend, namespace: str, *, kill_switch: KillSwitch
) -> list[dict[str, Any]]:
    """R0: list pods in namespace after checking kill switch."""
    kill_switch.assert_not_killed()
    return backend.get_pods(namespace)


def read_deployments(
    backend: ClusterBackend,
    namespace: str,
    *,
    kill_switch: KillSwitch,
    budget: IncidentBudget | None = None,
) -> list[dict[str, Any]]:
    """R0: list deployments and record original memory limits in IncidentBudget."""
    kill_switch.assert_not_killed()
    deployments = backend.get_deployments(namespace)
    if budget is not None:
        for dep in deployments:
            name = str(dep.get("name", ""))
            mem = dep.get("memory_limit_mi")
            if name and isinstance(mem, (int, float)) and mem > 0:
                budget.set_original_memory_limit(name, float(mem))
    return deployments


def read_events(
    backend: ClusterBackend, namespace: str, *, kill_switch: KillSwitch
) -> list[dict[str, Any]]:
    """R0: fetch recent Kubernetes events in namespace."""
    kill_switch.assert_not_killed()
    return backend.get_events(namespace)


def read_logs(
    backend: ClusterBackend, namespace: str, pod: str, *, kill_switch: KillSwitch, tail: int = 100
) -> str:
    """R0: fetch pod logs (must pass through quarantine before planner sees facts)."""
    kill_switch.assert_not_killed()
    return backend.get_logs(namespace, pod, tail=tail)


def read_rollout_history(
    backend: ClusterBackend, namespace: str, deployment: str, *, kill_switch: KillSwitch
) -> list[dict[str, Any]]:
    """R0: fetch deployment revision history."""
    kill_switch.assert_not_killed()
    return backend.get_rollout_history(namespace, deployment)


def read_prometheus_metric(
    backend: ClusterBackend, query: str, *, kill_switch: KillSwitch
) -> float | None:
    """R0: execute a PromQL instant query."""
    kill_switch.assert_not_killed()
    return backend.query_prometheus(query)


def _parse_memory_mi(raw: str | None) -> float:
    if not raw:
        return 256.0
    s = raw.strip()
    if s.endswith("Mi"):
        return float(s[:-2])
    if s.endswith("Gi"):
        return float(s[:-2]) * 1024.0
    return float(s)


class LiveClusterBackend:
    """Real Kubernetes + Prometheus HTTP backend for `live` mode."""

    mode = "LIVE"

    def __init__(self, prometheus_url: str | None = None) -> None:
        from kubernetes import client, config

        try:
            config.load_incluster_config()
        except config.ConfigException:
            config.load_kube_config()

        self.core_v1 = client.CoreV1Api()
        self.apps_v1 = client.AppsV1Api()
        self.prometheus_url = (
            prometheus_url or os.environ.get("PROMETHEUS_URL") or "http://127.0.0.1:9090"
        ).rstrip("/")

    def get_pods(self, namespace: str) -> list[dict[str, Any]]:
        pods = self.core_v1.list_namespaced_pod(namespace=namespace).items
        result: list[dict[str, Any]] = []
        for p in pods:
            statuses = p.status.container_statuses or []
            restarts = sum(s.restart_count for s in statuses)
            ready = bool(statuses) and all(s.ready for s in statuses)
            oom = any(
                s.last_state
                and s.last_state.terminated
                and s.last_state.terminated.reason == "OOMKilled"
                for s in statuses
            )
            result.append(
                {
                    "name": p.metadata.name,
                    "phase": p.status.phase,
                    "ready": ready,
                    "restarts": restarts,
                    "oom_killed": oom,
                }
            )
        return result

    def get_deployments(self, namespace: str) -> list[dict[str, Any]]:
        deps = self.apps_v1.list_namespaced_deployment(namespace=namespace).items
        out: list[dict[str, Any]] = []
        for d in deps:
            c = d.spec.template.spec.containers[0]
            limits = (c.resources.limits or {}) if c.resources else {}
            rev = int((d.metadata.annotations or {}).get("deployment.kubernetes.io/revision", "1"))
            out.append(
                {
                    "name": d.metadata.name,
                    "replicas": d.spec.replicas or 1,
                    "ready_replicas": d.status.ready_replicas or 0,
                    "revision": rev,
                    "memory_limit_mi": _parse_memory_mi(limits.get("memory")),
                }
            )
        return out

    def get_events(self, namespace: str) -> list[dict[str, Any]]:
        events = self.core_v1.list_namespaced_event(namespace=namespace).items
        return [
            {
                "reason": ev.reason,
                "message": ev.message,
                "involved": ev.involved_object.name if ev.involved_object else "",
            }
            for ev in events[-20:]
        ]

    def get_logs(self, namespace: str, pod: str, tail: int = 100) -> str:
        return self.core_v1.read_namespaced_pod_log(
            name=pod, namespace=namespace, tail_lines=tail
        )

    def get_rollout_history(self, namespace: str, deployment: str) -> list[dict[str, Any]]:
        rs_list = self.apps_v1.list_namespaced_replica_set(namespace=namespace).items
        history: list[dict[str, Any]] = []
        for rs in rs_list:
            owners = rs.metadata.owner_references or []
            if any(o.name == deployment for o in owners):
                rev = int(
                    (rs.metadata.annotations or {}).get("deployment.kubernetes.io/revision", "0")
                )
                image = rs.spec.template.spec.containers[0].image
                history.append({"revision": rev, "image": image, "replicaset": rs.metadata.name})
        return sorted(history, key=lambda x: x["revision"])

    def query_prometheus(self, query: str) -> float | None:
        resp = httpx.get(
            f"{self.prometheus_url}/api/v1/query",
            params={"query": query},
            timeout=10.0,
        )
        resp.raise_for_status()
        data = resp.json().get("data", {}).get("result", [])
        if not data:
            return None
        return float(data[0]["value"][1])

    def capture_snapshot(self, namespace: str, target: str) -> dict[str, Any]:
        deps = self.get_deployments(namespace)
        dep = next((d for d in deps if d["name"] == target), None)
        cm_version = 1
        try:
            cm = self.core_v1.read_namespaced_config_map(name=f"{target}-config", namespace=namespace)
            cm_version = int((cm.data or {}).get("version", "1"))
        except Exception:  # noqa: BLE001
            cm_version = 1
        return {
            "revision": dep["revision"] if dep else 1,
            "configmap_version": cm_version,
            "memory_limit_mi": dep["memory_limit_mi"] if dep else 256.0,
            "replicas": dep["replicas"] if dep else 1,
        }

    def rollout_undo(
        self, namespace: str, deployment: str, to_revision: int | None = None
    ) -> dict[str, Any]:
        history = self.get_rollout_history(namespace, deployment)
        if len(history) < 2 and to_revision is None:
            raise ToolExecutionError(f"No previous revision for {namespace}/{deployment}")
        target_rev = to_revision if to_revision is not None else history[-2]["revision"]
        match = next((h for h in history if h["revision"] == target_rev), None)
        if match is None:
            raise ToolExecutionError(f"Revision {target_rev} not found for {deployment}")
        body = {"spec": {"template": {"spec": {"containers": [{"name": deployment, "image": match["image"]}]}}}}
        self.apps_v1.patch_namespaced_deployment(name=deployment, namespace=namespace, body=body)
        return {"deployment": deployment, "restored_revision": target_rev}

    def revert_configmap(
        self, namespace: str, name: str, to_version: int | None = None
    ) -> dict[str, Any]:
        cm = self.core_v1.read_namespaced_config_map(name=name, namespace=namespace)
        data = dict(cm.data or {})
        prev = str(to_version if to_version is not None else max(1, int(data.get("version", "2")) - 1))
        data["version"] = prev
        self.core_v1.patch_namespaced_config_map(name=name, namespace=namespace, body={"data": data})
        return {"configmap": name, "version": int(prev)}

    def restart_pods(self, namespace: str, deployment: str) -> dict[str, Any]:
        from datetime import datetime, timezone

        ts = datetime.now(timezone.utc).isoformat()
        body = {"spec": {"template": {"metadata": {"annotations": {"noctua/restartedAt": ts}}}}}
        self.apps_v1.patch_namespaced_deployment(name=deployment, namespace=namespace, body=body)
        return {"deployment": deployment, "restarted_at": ts}

    def raise_memory_limit(
        self, namespace: str, deployment: str, new_limit_mi: float
    ) -> dict[str, Any]:
        return self.set_memory_limit(namespace, deployment, new_limit_mi)

    def set_memory_limit(
        self, namespace: str, deployment: str, limit_mi: float
    ) -> dict[str, Any]:
        body = {
            "spec": {
                "template": {
                    "spec": {
                        "containers": [
                            {
                                "name": deployment,
                                "resources": {"limits": {"memory": f"{int(limit_mi)}Mi"}},
                            }
                        ]
                    }
                }
            }
        }
        self.apps_v1.patch_namespaced_deployment(name=deployment, namespace=namespace, body=body)
        return {"deployment": deployment, "memory_limit_mi": int(limit_mi)}

    def scale_replicas(
        self, namespace: str, deployment: str, replicas: int
    ) -> dict[str, Any]:
        self.apps_v1.patch_namespaced_deployment_scale(
            name=deployment, namespace=namespace, body={"spec": {"replicas": replicas}}
        )
        return {"deployment": deployment, "replicas": replicas}
