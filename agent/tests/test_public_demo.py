"""Tests for NOCTUA_PUBLIC_DEMO=1 mode, same-origin static serving, rate limits, and SSE headers."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from noctua.api import create_app


def test_public_demo_refuses_live_mode_and_missing_token(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("NOCTUA_API_TOKEN", raising=False)
    with pytest.raises(RuntimeError, match="NOCTUA_API_TOKEN"):
        create_app(
            audit_path=tmp_path / "a.jsonl",
            stop_file=tmp_path / "STOP",
            mode="sim",
            public_demo=True,
        )

    with pytest.raises(RuntimeError, match="LIVE"):
        create_app(
            audit_path=tmp_path / "a.jsonl",
            stop_file=tmp_path / "STOP",
            mode="live",
            api_token="tok",
            public_demo=True,
        )


def test_public_demo_endpoints_static_and_sse_headers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("NOCTUA_TIME_COMPRESSION", "10000")
    dist = tmp_path / "dist"
    dist.mkdir()
    (dist / "index.html").write_text("<html><body>Noctua Demo</body></html>", encoding="utf-8")

    stop_file = tmp_path / "STOP"
    app = create_app(
        audit_path=tmp_path / "audit.jsonl",
        stop_file=stop_file,
        mode="sim",
        api_token="pub-tok",
        public_demo=True,
        static_dir=dist,
    )
    client = TestClient(app)

    # Static dashboard served from same origin
    root = client.get("/")
    assert root.status_code == 200
    assert "Noctua Demo" in root.text

    # /api/incidents reports public_demo=True
    inc = client.get("/api/incidents")
    assert inc.status_code == 200
    assert inc.json()["public_demo"] is True

    # /webhook and /resume disabled in public demo mode
    assert client.post("/api/webhook", json={}, headers={"X-Noctua-Token": "pub-tok"}).status_code == 403
    assert (
        client.post(
            "/api/resume",
            json={"confirmation": "RESUME"},
            headers={"X-Noctua-Token": "pub-tok"},
        ).status_code
        == 403
    )

    # Cross-origin demo trigger rejected
    cross = client.post(
        "/api/demo/trigger",
        json={"scenario": "bad_deploy", "time_compression": 100},
        headers={"Host": "demo.noctua.dev", "Origin": "https://evil.example"},
    )
    assert cross.status_code == 403

    # Same-origin demo trigger succeeds
    ok = client.post(
        "/api/demo/trigger",
        json={"scenario": "bad_deploy", "time_compression": 100},
        headers={"Host": "demo.noctua.dev", "Origin": "https://demo.noctua.dev"},
    )
    assert ok.status_code == 200
    assert ok.json()["state"] == "RESOLVED"

    # /kill in public demo does not write STOP file to disk
    kr = client.post("/api/kill", json={"reason": "viewer_kill"})
    assert kr.status_code == 200
    assert not stop_file.exists()

    # Demo trigger auto-resets kill state after run
    ok2 = client.post(
        "/api/demo/trigger",
        json={"scenario": "bad_deploy", "time_compression": 100},
        headers={"Host": "demo.noctua.dev", "Origin": "https://demo.noctua.dev"},
    )
    assert ok2.status_code == 200
    assert client.get("/api/incidents").json()["killed"] is False

    # Reset endpoint works
    assert (
        client.post(
            "/api/demo/reset",
            headers={"Host": "demo.noctua.dev", "Origin": "https://demo.noctua.dev"},
        ).status_code
        == 200
    )

    # SSE headers include no-cache and X-Accel-Buffering: no
    sse = client.get("/api/events?once=true")
    assert sse.status_code == 200
    assert sse.headers.get("cache-control") == "no-cache"
    assert sse.headers.get("x-accel-buffering") == "no"


def test_public_demo_per_ip_rate_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("NOCTUA_TIME_COMPRESSION", "10000")
    app = create_app(
        audit_path=tmp_path / "audit.jsonl",
        stop_file=tmp_path / "STOP",
        mode="sim",
        api_token="pub-tok",
        public_demo=True,
    )
    client = TestClient(app)
    headers = {"X-Forwarded-For": "203.0.113.9"}
    for _ in range(10):
        r = client.post("/api/demo/reset", headers=headers)
        assert r.status_code == 200
    r11 = client.post("/api/demo/reset", headers=headers)
    assert r11.status_code == 429
