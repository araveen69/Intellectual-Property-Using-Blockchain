from hashlib import sha256

from fastapi.testclient import TestClient

from blockchain import Blockchain
from crypto_utils import (
    generate_key_pair,
    load_private_key,
    sign_payload,
    verify_signature,
)
from database import db_connection
from server import create_app
from similarity import compare_fingerprints, fingerprint
from storage import LocalStorage


def _app(tmp_path):
    return create_app(
        db_path=tmp_path / "registry.sqlite3",
        storage=LocalStorage(root=tmp_path / "files"),
    )


def _registration(client, content=b"an original work", filename="work.txt"):
    private_key, public_key = generate_key_pair()
    owner = public_key.decode("utf-8").strip()
    title = "Original work"
    digest = sha256(content).hexdigest()
    challenge = client.post(
        "/challenge",
        json={"operation": "REGISTER", "sha256": digest},
    ).json()
    payload = {
        "operation": "REGISTER",
        "sha256": digest,
        "title": title,
        "owner_public_key": owner,
        "timestamp_utc": challenge["timestamp_utc"],
        "nonce": challenge["nonce"],
    }
    signature = sign_payload(private_key, payload)
    response = client.post(
        "/register",
        data={
            "title": title,
            "owner_public_key": owner,
            "timestamp_utc": challenge["timestamp_utc"],
            "nonce": challenge["nonce"],
            "signature_hex": signature,
        },
        files={"file": (filename, content)},
    )
    return response, private_key, public_key, digest


def test_registration_requires_signature_and_survives_restart(tmp_path):
    app = _app(tmp_path)
    with TestClient(app) as client:
        response, _, public_key, digest = _registration(client)
        assert response.status_code == 200
        assert client.get("/health").json()["chain_valid"] is True
        verified = client.get(f"/verify/{digest}").json()
        assert verified["found"] is True
        assert verified["current_owner_public_key"] == public_key.decode().strip()
        assert len(verified["ownership_history"]) == 1
        assert verified["ownership_history"][0]["signature_valid"] is True

    restarted_app = _app(tmp_path)
    with TestClient(restarted_app) as client:
        verified = client.get(f"/verify/{digest}").json()
        assert verified["found"] is True
        assert client.get("/health").json()["chain_valid"] is True


def test_invalid_signature_is_rejected(tmp_path):
    _, public_key = generate_key_pair()
    owner = public_key.decode().strip()
    content = b"signed content"
    with TestClient(_app(tmp_path)) as client:
        challenge = client.post(
            "/challenge",
            json={"operation": "REGISTER", "sha256": sha256(content).hexdigest()},
        ).json()
        response = client.post(
            "/register",
            data={
                "title": "Invalid signature",
                "owner_public_key": owner,
                "timestamp_utc": challenge["timestamp_utc"],
                "nonce": challenge["nonce"],
                "signature_hex": "00",
            },
            files={"file": ("work.txt", content)},
        )
    assert response.status_code == 401


def test_encrypted_ecdsa_key_signs_canonical_payload():
    password = b"a-test-passphrase"
    private_pem, public_pem = generate_key_pair(password)
    payload = {"operation": "test", "sha256": "a" * 64}
    private_key = load_private_key(private_pem, password)
    signature = sign_payload(private_key, payload)
    assert verify_signature(public_pem, payload, signature)
    assert not verify_signature(public_pem, {**payload, "sha256": "b" * 64}, signature)


def test_registration_challenge_cannot_be_replayed(tmp_path):
    content = b"one-time signed registration"
    digest = sha256(content).hexdigest()
    private_key, public_key = generate_key_pair()
    owner = public_key.decode().strip()
    title = "One-time registration"
    with TestClient(_app(tmp_path)) as client:
        challenge = client.post(
            "/challenge",
            json={"operation": "REGISTER", "sha256": digest},
        ).json()
        payload = {
            "operation": "REGISTER",
            "sha256": digest,
            "title": title,
            "owner_public_key": owner,
            "timestamp_utc": challenge["timestamp_utc"],
            "nonce": challenge["nonce"],
        }
        body = {
            "title": title,
            "owner_public_key": owner,
            "timestamp_utc": challenge["timestamp_utc"],
            "nonce": challenge["nonce"],
            "signature_hex": sign_payload(private_key, payload),
        }
        files = {"file": ("work.txt", content)}
        assert client.post("/register", data=body, files=files).status_code == 200
        assert client.post("/register", data=body, files=files).status_code == 401


def test_transfer_requires_current_owner_and_preserves_history(tmp_path):
    with TestClient(_app(tmp_path)) as client:
        registration, original_private, _, digest = _registration(client)
        assert registration.status_code == 200
        _, destination_public = generate_key_pair()
        destination = destination_public.decode().strip()
        challenge = client.post(
            "/challenge",
            json={"operation": "TRANSFER", "sha256": digest},
        ).json()
        timestamp = challenge["timestamp_utc"]
        nonce = challenge["nonce"]
        current_owner = client.get(f"/verify/{digest}").json()[
            "current_owner_public_key"
        ]
        payload = {
            "operation": "TRANSFER",
            "sha256": digest,
            "from_owner_public_key": current_owner,
            "to_owner_public_key": destination,
            "timestamp_utc": timestamp,
            "nonce": nonce,
        }
        body = {
            "to_owner_public_key": destination,
            "timestamp_utc": timestamp,
            "nonce": nonce,
            "signature_hex": sign_payload(original_private, payload),
        }
        transferred = client.post(f"/assets/{digest}/transfers", json=body)
        assert transferred.status_code == 200
        record = client.get(f"/verify/{digest}").json()
        assert record["current_owner_public_key"] == destination
        assert len(record["ownership_history"]) == 2
        assert all(event["signature_valid"] for event in record["ownership_history"])
        replay = client.post(f"/assets/{digest}/transfers", json=body)
        assert replay.status_code == 401


def test_similarity_and_certificate_endpoints(tmp_path):
    with TestClient(_app(tmp_path)) as client:
        assert client.get("/verify").status_code == 200
        response, _, _, digest = _registration(
            client,
            content=b"The quick brown fox jumps over a lazy dog",
            filename="story.txt",
        )
        assert response.status_code == 200
        matches = client.post(
            "/similarity",
            files={
                "file": (
                    "story.txt",
                    b"The quick brown fox jumps over a lazy dogs",
                )
            },
        ).json()["matches"]
        assert any(item["sha256"] == digest for item in matches)

        certificate = client.get(f"/assets/{digest}/certificate")
        assert certificate.status_code == 200
        assert certificate.headers["content-type"] == "application/pdf"
        assert certificate.content.startswith(b"%PDF")
        uploaded_verification = client.post(
            "/verify",
            files={
                "file": (
                    "story.txt",
                    b"The quick brown fox jumps over a lazy dog",
                )
            },
        )
        assert uploaded_verification.status_code == 200
        assert uploaded_verification.json()["sha256"] == digest


def test_chain_validation_detects_tampering(tmp_path):
    db_path = tmp_path / "chain.sqlite3"
    chain = Blockchain(db_path=db_path)
    chain.initialize()
    assert chain.validate_chain()
    with db_connection(db_path) as conn:
        conn.execute(
            "UPDATE blocks SET payload_json = ? WHERE block_index = 0",
            ('{"type":"TAMPERED"}',),
        )
    assert not chain.validate_chain()


def test_text_fingerprint_detects_near_duplicates():
    original = fingerprint(
        b"The quick brown fox jumps over the lazy dog",
        "original.txt",
    )
    near_copy = fingerprint(
        b"The quick brown fox jumps over the lazy dogs",
        "copy.txt",
    )
    assert compare_fingerprints(original, near_copy)


def test_image_fingerprint_detects_matching_images():
    from io import BytesIO

    from PIL import Image, ImageDraw

    image = Image.new("RGB", (64, 64), "white")
    ImageDraw.Draw(image).rectangle((12, 12, 52, 52), fill="black")
    output = BytesIO()
    image.save(output, format="PNG")
    original = fingerprint(output.getvalue(), "original.png")
    copy = fingerprint(output.getvalue(), "copy.png")
    assert original["image_phash"]
    assert compare_fingerprints(original, copy)
