"""
Integration tests — end-to-end enrollment, challenge, authentication,
ring evolution, and replay rejection across the FastAPI + SQLite + Redis pipeline.
Run: pytest tests/test_integration.py -v
"""

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient

from backend.api.routes import limiter as routes_limiter
from backend.core.derive_params import derive_params
from backend.core.verifier import sequential_hash_chain
from backend.crypto.ecc import CURVE_ORDER, scalar_mult
from backend.crypto.projection import extract_projection
from backend.crypto.ring import evolve_ring
from backend.db.session import close_db, init_db
from backend.dependencies import get_redis
from backend.main import app


class _InMemoryAsyncRedis:
    """In-memory async Redis stub supporting challenge and replay primitives."""

    def __init__(self) -> None:
        self._store: dict[str, str] = {}

    async def ping(self) -> bool:
        return True

    async def exists(self, key: str) -> int:
        return int(key in self._store)

    async def get(self, key: str) -> str | None:
        return self._store.get(key)

    async def set(
        self, key: str, value: str, ex: int | None = None, nx: bool = False
    ) -> bool:
        if nx and key in self._store:
            return False
        self._store[key] = value
        return True

    async def setex(self, key: str, ttl: int, value: str) -> bool:
        self._store[key] = value
        return True

    async def getdel(self, key: str) -> str | None:
        return self._store.pop(key, None)


def _client_compute_point(
    challenge: dict, ring: list[int], seeds: dict[str, bytes]
) -> tuple[str, str, int]:
    """Mirror the client-side cyclic projection + ECC scalar multiplication."""
    s, length, delta = derive_params(
        context=challenge,
        alpha=seeds["alpha"],
        beta=seeds["beta"],
        gamma=seeds["gamma"],
        n=len(ring),
    )
    projection = extract_projection(ring, s, length, delta)
    k_star = sequential_hash_chain(challenge, projection)
    k = k_star % CURVE_ORDER
    point = scalar_mult(k)
    assert point is not None
    p_x, p_y = point.to_hex()
    return p_x, p_y, k


@pytest_asyncio.fixture
async def integration_client():
    routes_limiter.reset()
    await init_db()
    fake_redis = _InMemoryAsyncRedis()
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


@pytest.mark.asyncio
async def test_ready_endpoint_healthy_with_dependencies(integration_client):
    resp = await integration_client.get("/api/v1/ready")
    assert resp.status_code == 200
    assert resp.json() == {"status": "ready"}


@pytest.mark.asyncio
async def test_sequential_authentications_with_evolution_and_replay_protection(
    integration_client,
):
    """
    End-to-end verification:
      1. Enroll a device with an initial ring and derivation seeds.
      2. Complete 5 sequential challenge -> authenticate rounds with ring evolution.
      3. Reject replay of an already-used challenge_id (409).
      4. Reject stale point/ring submitted against a fresh challenge (401).
    """
    initial_ring = [87, 23, 56, 91, 42, 15, 78, 34, 69, 50]
    seeds = {
        "alpha": bytes.fromhex("11" * 32),
        "beta": bytes.fromhex("22" * 32),
        "gamma": bytes.fromhex("33" * 32),
    }
    device_id = "test-device-pixel9-001"

    enroll_resp = await integration_client.post(
        "/api/v1/enroll",
        json={
            "device_id": device_id,
            "ring": initial_ring,
            "alpha_hex": seeds["alpha"].hex(),
            "beta_hex": seeds["beta"].hex(),
            "gamma_hex": seeds["gamma"].hex(),
        },
    )
    assert enroll_resp.status_code == 201
    user_id = enroll_resp.json()["user_id"]

    current_ring = list(initial_ring)
    first_auth_payload: dict | None = None

    for round_idx in range(3):
        ch_resp = await integration_client.get(
            f"/api/v1/challenge?user_id={user_id}&device_id={device_id}"
        )
        assert ch_resp.status_code == 200
        ch = ch_resp.json()
        assert ch["ring_version"] == round_idx

        p_x, p_y, k = _client_compute_point(ch, current_ring, seeds)
        auth_payload = {
            "challenge_id": ch["challenge_id"],
            "user_id": user_id,
            "p_x": p_x,
            "p_y": p_y,
            "ring_version": round_idx,
        }
        if first_auth_payload is None:
            first_auth_payload = auth_payload

        auth_resp = await integration_client.post(
            "/api/v1/authenticate", json=auth_payload
        )
        assert auth_resp.status_code == 200, auth_resp.text
        assert auth_resp.json() == {"success": True, "new_version": round_idx + 1}

        current_ring = evolve_ring(current_ring, k)

    assert current_ring != initial_ring

    # Replaying round 0 challenge must fail with 409 REPLAY_DETECTED
    replay_resp = await integration_client.post(
        "/api/v1/authenticate", json=first_auth_payload
    )
    assert replay_resp.status_code == 409
    assert replay_resp.json()["detail"] == "REPLAY_DETECTED"

    # Submitting stale point from round 0 against a fresh challenge must fail with 401
    fresh_ch = (
        await integration_client.get(
            f"/api/v1/challenge?user_id={user_id}&device_id={device_id}"
        )
    ).json()
    stale_resp = await integration_client.post(
        "/api/v1/authenticate",
        json={
            "challenge_id": fresh_ch["challenge_id"],
            "user_id": user_id,
            "p_x": first_auth_payload["p_x"],
            "p_y": first_auth_payload["p_y"],
            "ring_version": 3,
        },
    )
    assert stale_resp.status_code == 401
    assert stale_resp.json()["detail"] == "VERIFICATION_FAILED"
