"""Shared ClusterBackend protocol for live Kubernetes and simulated clusters."""

from __future__ import annotations

from typing import Any, Protocol


class ToolExecutionError(RuntimeError):
    """Raised when a typed tool fails during execution against the cluster."""


class ClusterBackend(Protocol):
    """Unified interface implemented by both LiveClusterBackend and SimCluster."""

    mode: str

    def get_pods(self, namespace: str) -> list[dict[str, Any]]: ...
    def get_deployments(self, namespace: str) -> list[dict[str, Any]]: ...
    def get_events(self, namespace: str) -> list[dict[str, Any]]: ...
    def get_logs(self, namespace: str, pod: str, tail: int = 100) -> str: ...
    def get_rollout_history(self, namespace: str, deployment: str) -> list[dict[str, Any]]: ...
    def query_prometheus(self, query: str) -> float | None: ...
    def capture_snapshot(self, namespace: str, target: str) -> dict[str, Any]: ...

    def rollout_undo(
        self, namespace: str, deployment: str, to_revision: int | None = None
    ) -> dict[str, Any]: ...

    def revert_configmap(
        self, namespace: str, name: str, to_version: int | None = None
    ) -> dict[str, Any]: ...

    def restart_pods(self, namespace: str, deployment: str) -> dict[str, Any]: ...

    def raise_memory_limit(
        self, namespace: str, deployment: str, new_limit_mi: float
    ) -> dict[str, Any]: ...

    def set_memory_limit(
        self, namespace: str, deployment: str, limit_mi: float
    ) -> dict[str, Any]: ...

    def scale_replicas(
        self, namespace: str, deployment: str, replicas: int
    ) -> dict[str, Any]: ...