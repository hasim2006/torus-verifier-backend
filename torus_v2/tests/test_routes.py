"""
API endpoint tests.
Run: pytest tests/test_routes.py -v
"""

import pytest
import pytest_asyncio
from unittest.mock import AsyncMock, patch
from uuid import uuid4

from httpx import AsyncClient, ASGITransport
from backend.api.routes import limiter as routes_limiter
from backend.db.session import close_db, init_db
from backend.dependencies import get_redis
from backend.main import app


class _InMemoryRedis:
    """Minimal async Redis stub for isolated route tests."""

    def __init__(self) -> None:
        self._store: dict[str, str] = {}

    async def ping(self) -> bool:
        return True

    async def exists(self, key: str) -> int:
        return int(key in self._store)

    async def get(self, key: str) -> str | None:
        return self._store.get(key)

    async def set(self, key: str, value: str, ex: int | None = None, nx: bool = False) -> bool:
        if nx and key in self._store:
            return False
        self._store[key] = value
        return True

    async def setex(self, key: str, ttl: int, value: str) -> bool:
        self._store[key] = value
        return True


@pytest_asyncio.fixture
async def client():
    routes_limiter.reset()
    await init_db()
    fake_redis = _InMemoryRedis()
    app.dependency_overrides[get_redis] = lambda: fake_redis
    try:
        async with AsyncClient(
            transport=ASGITransport(app=app), base_url="http://test"
        ) as ac:
            yield ac
    finally:
        app.dependency_overrides.clear()
        routes_limiter.reset()
        await close_db()


# ── Health / Ready ────────────────────────────────────────────────────────────

class TestHealthEndpoints:

    @pytest.mark.asyncio
    async def test_health(self, client):
        resp = await client.get("/api/v1/health")
        assert resp.status_code == 200
        assert resp.json() == {"status": "ok"}

    @pytest.mark.asyncio
    async def test_ready_returns_200_or_503(self, client):
        # Either all deps up (200) or some down (503) — both are valid responses
        resp = await client.get("/api/v1/ready")
        assert resp.status_code in (200, 503)


# ── /authenticate validation ──────────────────────────────────────────────────

class TestAuthValidation:

    @pytest.mark.asyncio
    async def test_invalid_p_x_rejected(self, client):
        payload = {
            "challenge_id" : str(uuid4()),
            "user_id"      : str(uuid4()),
            "p_x"          : "ZZZZ",       # not valid hex64
            "p_y"          : "a" * 64,
            "ring_version" : 0,
        }
        resp = await client.post("/api/v1/authenticate", json=payload)
        assert resp.status_code == 422

    @pytest.mark.asyncio
    async def test_wrong_length_p_rejected(self, client):
        payload = {
            "challenge_id" : str(uuid4()),
            "user_id"      : str(uuid4()),
            "p_x"          : "aa",          # too short
            "p_y"          : "bb",
            "ring_version" : 0,
        }
        resp = await client.post("/api/v1/authenticate", json=payload)
        assert resp.status_code == 422

    @pytest.mark.asyncio
    async def test_negative_ring_version_rejected(self, client):
        payload = {
            "challenge_id" : str(uuid4()),
            "user_id"      : str(uuid4()),
            "p_x"          : "a" * 64,
            "p_y"          : "b" * 64,
            "ring_version" : -1,
        }
        resp = await client.post("/api/v1/authenticate", json=payload)
        assert resp.status_code == 422

    @pytest.mark.asyncio
    async def test_replay_rejected(self, client):
        """Second submission of the same challenge_id must return 409."""
        challenge_id = str(uuid4())
        payload = {
            "challenge_id" : challenge_id,
            "user_id"      : str(uuid4()),
            "p_x"          : "a" * 64,
            "p_y"          : "b" * 64,
            "ring_version" : 0,
        }

        with patch("backend.api.routes.is_replay", new_callable=AsyncMock) as mock_replay, \
             patch("backend.api.routes.mark_used",  new_callable=AsyncMock):
            seen: set[str] = set()

            async def fake_is_replay(cid, redis):
                return str(cid) in seen

            async def fake_mark_used(cid, redis):
                seen.add(str(cid))

            mock_replay.side_effect = fake_is_replay

            # First attempt passes replay check (may fail auth — that's fine)
            await client.post("/api/v1/authenticate", json=payload)

            # Force the second attempt to be seen as a replay
            seen.add(challenge_id)
            mock_replay.side_effect = fake_is_replay
            resp2 = await client.post("/api/v1/authenticate", json=payload)
            assert resp2.status_code == 409

    @pytest.mark.asyncio
    async def test_error_response_no_crypto_material(self, client):
        """Error responses must never contain ring/scalar/seed data."""
        payload = {
            "challenge_id" : str(uuid4()),
            "user_id"      : str(uuid4()),
            "p_x"          : "a" * 64,
            "p_y"          : "b" * 64,
            "ring_version" : 0,
        }
        resp = await client.post("/api/v1/authenticate", json=payload)
        body = resp.text.lower()
        for forbidden in ["ring", "projection", "scalar", "seed", "alpha", "beta", "gamma"]:
            assert forbidden not in body, f"Forbidden term '{forbidden}' in error response"

    @pytest.mark.asyncio
    async def test_enroll_requires_api_key_when_configured(self, client, monkeypatch):
        from backend.config import settings as app_settings

        monkeypatch.setattr(app_settings, "enroll_api_key", "test-enroll-secret-key")
        payload = {
            "device_id": "device-test-1234",
            "ring": [1, 2, 3, 4, 5, 6, 7, 8],
            "alpha_hex": "a" * 64,
            "beta_hex": "b" * 64,
            "gamma_hex": "c" * 64,
        }
        unauth = await client.post("/api/v1/enroll", json=payload)
        assert unauth.status_code == 401

        auth = await client.post(
            "/api/v1/enroll",
            json=payload,
            headers={"X-API-Key": "test-enroll-secret-key"},
        )
        assert auth.status_code == 201

    @pytest.mark.asyncio
    async def test_challenge_avoids_user_enumeration(self, client):
        """Missing user_id and wrong device_id must return identical 403 error."""
        enroll_resp = await client.post(
            "/api/v1/enroll",
            json={
                "device_id": "registered-device-1",
                "ring": [1, 2, 3, 4, 5, 6, 7, 8],
                "alpha_hex": "a" * 64,
                "beta_hex": "b" * 64,
                "gamma_hex": "c" * 64,
            },
        )
        assert enroll_resp.status_code == 201
        uid = enroll_resp.json()["user_id"]

        missing = await client.get(f"/api/v1/challenge?user_id={uuid4()}&device_id=any")
        mismatch = await client.get(f"/api/v1/challenge?user_id={uid}&device_id=wrong-device")
        assert missing.status_code == 403
        assert mismatch.status_code == 403
        assert missing.json() == mismatch.json()
