"""Two clients edit a tenant-shared LWW document on the real loopback listener."""

import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from contextlib import closing

from app.services.prod_auth_guard import SqliteAuthRepository
from core.prod_batch13.f22_routes import COLLECTION
from scripts.ci.smoke_f01_runtime import request, service


def main():
    env = dict(os.environ, SVD_SIGNING_SECRET="s" * 32, SVD_ENCRYPTION_KEY="e" * 32)
    with TemporaryDirectory(prefix="svd-f22-") as tmp:
        db = Path(tmp) / "collab.db"
        with closing(SqliteAuthRepository(db)) as auth:
            _, alice = auth.issue_api_key(
                tenant_id="a", actor_id="alice", roles=["operator"]
            )
            _, bob = auth.issue_api_key(
                tenant_id="a", actor_id="bob", roles=["operator"]
            )
            key_id, viewer = auth.issue_api_key(
                tenant_id="a", actor_id="viewer", roles=["viewer"]
            )
            _, foreign = auth.issue_api_key(
                tenant_id="b", actor_id="alice", roles=["operator"]
            )

        def h(key, idem="create"):
            return {
                "X-API-Key": key,
                "Content-Type": "application/json",
                "Idempotency-Key": idem,
            }

        with service(db, env, "--f22-collab") as base:
            code, raw = request(
                base,
                COLLECTION,
                headers=h(alice),
                body=dict(
                    room_slug="room",
                    title="fixture",
                    initial_state={},
                    max_concurrent_editors=2,
                ),
            )
            assert code == 201
            doc = json.loads(raw)
            url = COLLECTION + "/" + doc["doc_id"]
            assert request(base, url, headers=h(foreign))[0] == 404
            assert request(base, url)[0] == 401
            delta = {
                "operations": [{"key": "title", "clock": 1, "value": "Alice"}],
                "expected_version": 1,
            }
            code, raw = request(base, url + "/delta", headers=h(alice, "a"), body=delta)
            assert code == 200 and json.loads(raw)["version"] == 2
            replay_code, replay_raw = request(
                base, url + "/delta", headers=h(alice, "a"), body=delta
            )
            assert replay_code == code and json.loads(replay_raw) == json.loads(raw)
            second = {
                "operations": [{"key": "title", "clock": 1, "value": "Bob"}],
                "expected_version": 1,
            }
            assert (
                request(base, url + "/delta", headers=h(bob, "b"), body=second)[0]
                == 409
            )
            code, raw = request(
                base,
                url + "/delta",
                headers=h(bob, "b"),
                body=second | {"expected_version": 2},
            )
            assert code == 200 and json.loads(raw)["state"]["title"]["value"] == "Bob"
            assert (
                request(base, url + "/delta", headers=h(viewer, "no"), body=second)[0]
                == 403
            )
            for key in (alice, bob):
                code, _ = request(
                    base,
                    url + "/presence",
                    headers=h(key),
                    body={"cursor": {"offset": 1}, "lamport_clock": 1},
                )
                assert code == 200
            code, raw = request(base, url, headers=h(viewer))
            final = json.loads(raw)
            assert (
                code == 200
                and final["version"] == 3
                and len(final["active_editors"]) == 2
            )
        with service(db, env, "--f22-collab") as base:
            assert json.loads(request(base, url, headers=h(viewer))[1]) == final
            with closing(SqliteAuthRepository(db)) as auth:
                auth.revoke_api_key(key_id)
            assert request(base, url, headers=h(viewer))[0] == 401
    print(
        "F22 local collaboration smoke passed: two editors, revision conflict/retry, presence, tenant isolation, restart and revocation."
    )


if __name__ == "__main__":
    main()
