from app.services.accounts import decoy_salt
from tests.factories import KDF, register, signup_payload


def test_health(client):
    response = client.get("/api/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_signup_login_and_kdf_round_trip(client):
    created = register(client, "Alice@Example.com")
    assert created["user"]["email"] == "alice@example.com"
    body = client.get("/api/auth/kdf", params={"email": "alice@example.com"}).json()
    assert body["kdf_salt"] == created["payload"]["kdf_salt"]
    assert body["kdf_params"] == KDF

    logged_in = client.post(
        "/api/auth/login",
        json={"email": "alice@example.com", "auth_verifier": created["payload"]["auth_verifier"]},
    )
    assert logged_in.status_code == 200
    assert logged_in.json()["user"]["encrypted_private_keys"] == created["user"]["encrypted_private_keys"]
    assert "password_hash" not in logged_in.text
    assert "auth_verifier" not in logged_in.json()["user"]


def test_duplicate_signup_is_rejected(client):
    register(client, "ada@example.com")
    again = client.post("/api/auth/signup", json=signup_payload("ada@example.com", verifier_fill=8))
    assert again.status_code == 409


def test_unknown_and_wrong_password_share_an_error(client):
    created = register(client, "bea@example.com")
    wrong = client.post(
        "/api/auth/login",
        json={
            "email": "bea@example.com",
            "auth_verifier": signup_payload("x@y.com", verifier_fill=9)["auth_verifier"],
        },
    )
    missing = client.post(
        "/api/auth/login",
        json={"email": "nobody@example.com", "auth_verifier": created["payload"]["auth_verifier"]},
    )
    assert wrong.status_code == 401
    assert missing.status_code == 401
    assert wrong.json()["detail"] == missing.json()["detail"] == "Invalid email or password."


def test_kdf_for_unknown_email_is_a_stable_decoy(client):
    first = client.get("/api/auth/kdf", params={"email": "ghost@example.com"})
    second = client.get("/api/auth/kdf", params={"email": "ghost@example.com"})
    other = client.get("/api/auth/kdf", params={"email": "other-ghost@example.com"})
    assert first.status_code == 200
    assert first.json() == second.json()
    assert first.json()["kdf_salt"] != other.json()["kdf_salt"]
    assert first.json()["kdf_params"] == KDF
    expected = decoy_salt("ghost@example.com", "test-jwt-secret-which-is-long-enough")
    from app.encoding import b64e

    assert first.json()["kdf_salt"] == b64e(expected)


def test_weak_kdf_and_bad_key_length_are_rejected(client):
    weak = signup_payload("weak@example.com")
    weak["kdf_params"] = {**KDF, "memory_kib": 1024}
    assert client.post("/api/auth/signup", json=weak).status_code == 422

    short_key = signup_payload("short@example.com")
    short_key["mlkem_public_key"] = "aaaa"
    assert client.post("/api/auth/signup", json=short_key).status_code == 422


def test_invalid_email_on_kdf(client):
    response = client.get("/api/auth/kdf", params={"email": "not-an-email"})
    assert response.status_code == 400
