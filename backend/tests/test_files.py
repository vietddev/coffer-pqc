from app.sizes import MLDSA65_SIGNATURE
from tests.factories import bearer, complete_body, register, solid, upload_ready, wrap_body


def test_upload_list_download_metadata_and_delete(client):
    alice = register(client, "alice@example.com")
    initiated, detail = upload_ready(client, alice["token"], alice["user"], filename="../secret notes.txt")
    assert initiated["filename"] == "secret notes.txt"
    assert detail["filename"] == "secret notes.txt"
    assert detail["owner_email"] == "alice@example.com"
    assert detail["wraps"][0]["recipient_id"] == alice["user"]["id"]
    assert detail["download_url"].startswith("memory://get/")

    listed = client.get("/api/files", headers=bearer(alice["token"]))
    assert listed.status_code == 200
    body = listed.json()
    assert [item["filename"] for item in body["mine"]] == ["secret notes.txt"]
    assert body["shared"] == []
    assert body["mine"][0]["recipients"] == []

    deleted = client.delete(f"/api/files/{detail['id']}", headers=bearer(alice["token"]))
    assert deleted.status_code == 204
    missing = client.get(f"/api/files/{detail['id']}", headers=bearer(alice["token"]))
    assert missing.status_code == 404
    assert client.get("/api/files", headers=bearer(alice["token"])).json()["mine"] == []


def test_pending_upload_is_hidden_and_complete_checks_storage(client):
    alice = register(client, "alice2@example.com")
    started = client.post(
        "/api/files/uploads",
        headers=bearer(alice["token"]),
        json={
            "filename": "draft.txt",
            "content_type": "text/plain; charset=utf-8",
            "plaintext_size": 8,
            "ciphertext_size": 24,
        },
    )
    assert started.status_code == 201, started.text
    initiated = started.json()
    assert initiated["content_type"] == "text/plain"
    assert client.get("/api/files", headers=bearer(alice["token"])).json()["mine"] == []

    early = client.post(
        f"/api/files/{initiated['file_id']}/complete",
        headers=bearer(alice["token"]),
        json=complete_body(alice["user"], [wrap_body(alice["user"]["id"])]),
    )
    assert early.status_code == 400

    client.app.state.storage.put(initiated["storage_key"], b"short")
    mismatched = client.post(
        f"/api/files/{initiated['file_id']}/complete",
        headers=bearer(alice["token"]),
        json=complete_body(alice["user"], [wrap_body(alice["user"]["id"])]),
    )
    assert mismatched.status_code == 400

    client.app.state.storage.put(initiated["storage_key"], b"y" * initiated["ciphertext_size"])
    without_owner = complete_body(alice["user"], [wrap_body("00000000-0000-0000-0000-000000000099")])
    # recipient does not exist, and is not the owner
    rejected = client.post(
        f"/api/files/{initiated['file_id']}/complete",
        headers=bearer(alice["token"]),
        json=without_owner,
    )
    assert rejected.status_code == 400

    wrong_signer = complete_body(alice["user"], [wrap_body(alice["user"]["id"])])
    wrong_signer["signer_public_key"] = solid(MLDSA65_SIGNATURE and 1952, 9)
    bad_key = client.post(
        f"/api/files/{initiated['file_id']}/complete",
        headers=bearer(alice["token"]),
        json=wrong_signer,
    )
    assert bad_key.status_code == 400

    finished = client.post(
        f"/api/files/{initiated['file_id']}/complete",
        headers=bearer(alice["token"]),
        json=complete_body(alice["user"], [wrap_body(alice["user"]["id"])]),
    )
    assert finished.status_code == 200, finished.text
    again = client.post(
        f"/api/files/{initiated['file_id']}/complete",
        headers=bearer(alice["token"]),
        json=complete_body(alice["user"], [wrap_body(alice["user"]["id"])]),
    )
    assert again.status_code == 409


def test_share_unshare_and_access_control(client):
    alice = register(client, "owner@example.com", key_fill=2)
    bob = register(client, "bob@example.com", key_fill=4, verifier_fill=5)
    cara = register(client, "cara@example.com", key_fill=6, verifier_fill=7)
    _, detail = upload_ready(client, alice["token"], alice["user"], filename="plan.txt", plaintext=40)

    stranger = client.get(f"/api/files/{detail['id']}", headers=bearer(bob["token"]))
    assert stranger.status_code == 404
    assert client.delete(f"/api/files/{detail['id']}", headers=bearer(bob["token"])).status_code == 404

    unknown = client.post(
        f"/api/files/{detail['id']}/shares",
        headers=bearer(alice["token"]),
        json={
            "recipient_email": "missing@example.com",
            "wrap": wrap_body(bob["user"]["id"], fill=20),
            "signature": solid(MLDSA65_SIGNATURE, 21),
        },
    )
    assert unknown.status_code == 404

    self_share = client.post(
        f"/api/files/{detail['id']}/shares",
        headers=bearer(alice["token"]),
        json={
            "recipient_email": "owner@example.com",
            "wrap": wrap_body(alice["user"]["id"], fill=22),
            "signature": solid(MLDSA65_SIGNATURE, 23),
        },
    )
    assert self_share.status_code == 400

    shared = client.post(
        f"/api/files/{detail['id']}/shares",
        headers=bearer(alice["token"]),
        json={
            "recipient_email": "Bob@Example.com",
            "wrap": wrap_body(bob["user"]["id"], fill=24),
            "signature": solid(MLDSA65_SIGNATURE, 25),
        },
    )
    assert shared.status_code == 201, shared.text
    shared_body = shared.json()
    assert {wrap["recipient_email"] for wrap in shared_body["wraps"]} == {
        "owner@example.com",
        "bob@example.com",
    }
    mine = client.get("/api/files", headers=bearer(alice["token"])).json()["mine"]
    assert mine[0]["recipients"] == [{"id": bob["user"]["id"], "email": "bob@example.com"}]

    bob_list = client.get("/api/files", headers=bearer(bob["token"])).json()
    assert [item["filename"] for item in bob_list["shared"]] == ["plan.txt"]
    assert bob_list["shared"][0]["owner_email"] == "owner@example.com"
    bob_detail = client.get(f"/api/files/{detail['id']}", headers=bearer(bob["token"]))
    assert bob_detail.status_code == 200
    assert bob_detail.json()["signature"] == solid(MLDSA65_SIGNATURE, 25)

    duplicate = client.post(
        f"/api/files/{detail['id']}/shares",
        headers=bearer(alice["token"]),
        json={
            "recipient_email": "bob@example.com",
            "wrap": wrap_body(bob["user"]["id"], fill=26),
            "signature": solid(MLDSA65_SIGNATURE, 27),
        },
    )
    assert duplicate.status_code == 409

    # Cara is not a recipient and still cannot see the file. Bob cannot delete it.
    assert client.get(f"/api/files/{detail['id']}", headers=bearer(cara["token"])).status_code == 404
    assert client.delete(f"/api/files/{detail['id']}", headers=bearer(bob["token"])).status_code == 404

    removed = client.post(
        f"/api/files/{detail['id']}/unshare",
        headers=bearer(alice["token"]),
        json={"recipient_id": bob["user"]["id"], "signature": solid(MLDSA65_SIGNATURE, 28)},
    )
    assert removed.status_code == 200, removed.text
    assert [wrap["recipient_email"] for wrap in removed.json()["wraps"]] == ["owner@example.com"]
    assert client.get(f"/api/files/{detail['id']}", headers=bearer(bob["token"])).status_code == 404

    owner_unwrap = client.post(
        f"/api/files/{detail['id']}/unshare",
        headers=bearer(alice["token"]),
        json={"recipient_id": alice["user"]["id"], "signature": solid(MLDSA65_SIGNATURE, 29)},
    )
    assert owner_unwrap.status_code == 400


def test_upload_validation(client):
    alice = register(client, "limits@example.com")
    headers = bearer(alice["token"])
    empty = client.post(
        "/api/files/uploads",
        headers=headers,
        json={
            "filename": "empty.txt",
            "content_type": "text/plain",
            "plaintext_size": 0,
            "ciphertext_size": 16,
        },
    )
    assert empty.status_code == 422

    mismatch = client.post(
        "/api/files/uploads",
        headers=headers,
        json={
            "filename": "odd.bin",
            "content_type": "application/octet-stream",
            "plaintext_size": 10,
            "ciphertext_size": 40,
        },
    )
    assert mismatch.status_code == 422

    huge = client.post(
        "/api/files/uploads",
        headers=headers,
        json={
            "filename": "huge.bin",
            "content_type": "application/octet-stream",
            "plaintext_size": 60_000_000,
            "ciphertext_size": 60_000_000 + 16,
        },
    )
    assert huge.status_code == 413

    assert client.get("/api/files").status_code == 401
    assert client.get("/api/users/lookup", params={"email": "limits@example.com"}).status_code == 401
    found = client.get(
        "/api/users/lookup",
        params={"email": "limits@example.com"},
        headers=headers,
    )
    assert found.status_code == 200
    assert found.json()["id"] == alice["user"]["id"]
