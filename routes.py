import json
import re
import secrets
from pathlib import Path
from datetime import datetime, timedelta, timezone
from typing import Literal
from urllib.parse import urlencode

from fastapi import APIRouter, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import StreamingResponse
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, Field

from blockchain import Blockchain
from certificates import generate_certificate
from crypto_utils import (
    canonical_json,
    is_valid_public_key,
    sha256_bytes,
    verify_signature,
)
from database import db_connection
from similarity import compare_fingerprints, fingerprint


router = APIRouter()
templates = Jinja2Templates(
    directory=Path(__file__).resolve().parent / "templates"
)
MAX_UPLOAD_BYTES = 50 * 1024 * 1024
SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")


class TransferRequest(BaseModel):
    to_owner_public_key: str = Field(min_length=1, max_length=2048)
    timestamp_utc: str = Field(min_length=1, max_length=64)
    nonce: str = Field(min_length=16, max_length=128)
    signature_hex: str = Field(min_length=1, max_length=512)


class ChallengeRequest(BaseModel):
    operation: Literal["REGISTER", "TRANSFER"]
    sha256: str = Field(pattern=r"^[0-9a-fA-F]{64}$")


def _db(request):
    return db_connection(request.app.state.db_path)


def _read_timestamp(value):
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise HTTPException(status_code=422, detail="Invalid ISO-8601 timestamp.") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise HTTPException(status_code=422, detail="Timestamp must include a timezone.")
    return value


def _consume_challenge(conn, operation, sha256, timestamp_utc, nonce):
    challenge = conn.execute(
        """
        SELECT operation, asset_sha256, issued_at, consumed_at
        FROM signing_challenges
        WHERE nonce = ?
        """,
        (nonce,),
    ).fetchone()
    if (
        challenge is None
        or challenge["operation"] != operation
        or challenge["asset_sha256"] != sha256
        or challenge["issued_at"] != timestamp_utc
        or challenge["consumed_at"] is not None
    ):
        raise HTTPException(status_code=401, detail="Missing, expired, or used signing challenge.")
    issued_at = datetime.fromisoformat(timestamp_utc.replace("Z", "+00:00"))
    age = datetime.now(timezone.utc) - issued_at.astimezone(timezone.utc)
    if age < timedelta(0) or age > timedelta(minutes=10):
        raise HTTPException(status_code=401, detail="Signing challenge has expired.")
    conn.execute(
        "UPDATE signing_challenges SET consumed_at = ? WHERE nonce = ?",
        (datetime.now(timezone.utc).isoformat(), nonce),
    )


def _read_upload(file_data):
    if len(file_data) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="File exceeds the 50 MiB upload limit.")
    return file_data


def _similar_assets(conn, candidate):
    if not candidate.get("text_simhash") and not candidate.get("image_phash"):
        return []
    rows = conn.execute(
        """
        SELECT a.sha256, a.title, a.current_owner_public_key,
               f.text_simhash, f.image_phash
        FROM similarity_fingerprints AS f
        JOIN ip_assets AS a ON a.sha256 = f.asset_sha256
        """
    ).fetchall()
    best_matches = {}
    for row in rows:
        comparisons = compare_fingerprints(candidate, dict(row))
        for comparison in comparisons:
            existing = best_matches.get(row["sha256"])
            if existing is None or comparison["similarity"] > existing["similarity"]:
                best_matches[row["sha256"]] = {
                    "sha256": row["sha256"],
                    "title": row["title"],
                    "owner_public_key": row["current_owner_public_key"],
                    **comparison,
                }
    return sorted(
        best_matches.values(),
        key=lambda item: item["similarity"],
        reverse=True,
    )


def _verification_result(conn, sha256):
    asset = conn.execute(
        "SELECT * FROM ip_assets WHERE sha256 = ?",
        (sha256,),
    ).fetchone()
    if asset is None:
        return {"found": False, "sha256": sha256, "ownership_history": []}

    events = conn.execute(
        """
        SELECT event_type, previous_owner_public_key, new_owner_public_key,
               timestamp_utc, signature_hex, signed_payload, nonce, block_index
        FROM ownership_events
        WHERE asset_sha256 = ?
        ORDER BY event_id
        """,
        (sha256,),
    ).fetchall()
    history = []
    for event in events:
        signed_payload = json.loads(event["signed_payload"])
        signing_key = (
            event["previous_owner_public_key"]
            or event["new_owner_public_key"]
        )
        history.append(
            {
                "event_type": event["event_type"],
                "previous_owner_public_key": event["previous_owner_public_key"],
                "new_owner_public_key": event["new_owner_public_key"],
                "timestamp_utc": event["timestamp_utc"],
                "signature_hex": event["signature_hex"],
                "signed_payload": signed_payload,
                "nonce": event["nonce"],
                "block_index": event["block_index"],
                "signature_valid": verify_signature(
                    signing_key.encode("utf-8"),
                    signed_payload,
                    event["signature_hex"],
                ),
            }
        )
    return {
        "found": True,
        "sha256": asset["sha256"],
        "title": asset["title"],
        "original_timestamp": asset["created_at"],
        "timestamp": asset["created_at"],
        "owner": asset["current_owner_public_key"],
        "current_owner_public_key": asset["current_owner_public_key"],
        "registration_block_index": asset["registration_block_index"],
        "ownership_history": history,
    }


@router.get("/health")
def health(request: Request):
    return {"status": "ok", "chain_valid": request.app.state.blockchain.validate_chain()}


@router.post("/challenge")
def issue_challenge(body: ChallengeRequest, request: Request):
    sha256 = body.sha256.lower()
    timestamp_utc = datetime.now(timezone.utc).isoformat()
    nonce = secrets.token_urlsafe(32)
    with db_connection(request.app.state.db_path) as conn:
        cutoff = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
        conn.execute(
            "DELETE FROM signing_challenges WHERE issued_at < ?",
            (cutoff,),
        )
        conn.execute(
            """
            INSERT INTO signing_challenges
                (nonce, operation, asset_sha256, issued_at)
            VALUES (?, ?, ?, ?)
            """,
            (nonce, body.operation, sha256, timestamp_utc),
        )
    return {
        "operation": body.operation,
        "sha256": sha256,
        "timestamp_utc": timestamp_utc,
        "nonce": nonce,
    }


@router.post("/register")
async def register(
    request: Request,
    file: UploadFile = File(...),
    title: str = Form(..., min_length=1, max_length=250),
    owner_public_key: str = Form(..., max_length=2048),
    timestamp_utc: str = Form(..., max_length=64),
    nonce: str = Form(..., min_length=16, max_length=128),
    signature_hex: str = Form(..., min_length=1, max_length=512),
):
    data = _read_upload(await file.read(MAX_UPLOAD_BYTES + 1))
    sha256 = sha256_bytes(data)
    title = title.strip()
    if not title:
        raise HTTPException(status_code=422, detail="Title cannot be blank.")
    timestamp_utc = _read_timestamp(timestamp_utc)
    public_key = owner_public_key.strip().encode("utf-8")
    if not is_valid_public_key(public_key):
        raise HTTPException(status_code=422, detail="Invalid ECDSA public key.")
    signed_payload = {
        "operation": "REGISTER",
        "sha256": sha256,
        "title": title,
        "owner_public_key": owner_public_key.strip(),
        "timestamp_utc": timestamp_utc,
        "nonce": nonce,
    }
    if not verify_signature(public_key, signed_payload, signature_hex):
        raise HTTPException(status_code=401, detail="Invalid registration signature.")

    candidate = fingerprint(data, file.filename or "")
    db_path = request.app.state.db_path
    storage = request.app.state.storage
    blockchain = request.app.state.blockchain

    with db_connection(db_path) as conn:
        conn.execute("BEGIN IMMEDIATE")
        try:
            _consume_challenge(
                conn,
                "REGISTER",
                sha256,
                timestamp_utc,
                nonce,
            )
            if conn.execute(
                "SELECT 1 FROM ip_assets WHERE sha256 = ?",
                (sha256,),
            ).fetchone():
                raise HTTPException(status_code=409, detail="This SHA-256 is already registered.")
            stored = storage.save(data, sha256)
            matches = _similar_assets(conn, candidate)
            block = blockchain.append_block(
                conn,
                {
                    **signed_payload,
                    "signature_hex": signature_hex,
                    "storage_uri": stored.uri,
                },
            )
            conn.execute(
                """
                INSERT INTO ip_assets
                    (sha256, title, created_at, current_owner_public_key,
                     storage_uri, registration_block_index)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    sha256,
                    title,
                    timestamp_utc,
                    owner_public_key.strip(),
                    stored.uri,
                    block.block_index,
                ),
            )
            conn.execute(
                """
                INSERT INTO ownership_events
                    (asset_sha256, event_type, previous_owner_public_key,
                     new_owner_public_key, signed_payload, signature_hex,
                     nonce, timestamp_utc, block_index)
                VALUES (?, 'REGISTER', NULL, ?, ?, ?, ?, ?, ?)
                """,
                (
                    sha256,
                    owner_public_key.strip(),
                    canonical_json(signed_payload),
                    signature_hex,
                    nonce,
                    timestamp_utc,
                    block.block_index,
                ),
            )
            conn.execute(
                """
                INSERT INTO similarity_fingerprints
                    (asset_sha256, text_simhash, image_phash)
                VALUES (?, ?, ?)
                """,
                (sha256, candidate["text_simhash"], candidate["image_phash"]),
            )
            conn.commit()
        except Exception:
            conn.rollback()
            raise

    return {
        "status": "registered",
        "sha256": sha256,
        "hash": sha256,
        "tx": block.block_hash,
        "block_index": block.block_index,
        "timestamp_utc": timestamp_utc,
        "similarity_matches": matches,
    }


@router.post("/assets/{sha256}/transfers")
def transfer(
    sha256: str,
    body: TransferRequest,
    request: Request,
):
    sha256 = sha256.lower()
    if not SHA256_PATTERN.fullmatch(sha256):
        raise HTTPException(status_code=422, detail="A 64-character SHA-256 is required.")
    timestamp_utc = _read_timestamp(body.timestamp_utc)
    destination_key = body.to_owner_public_key.strip()
    if not is_valid_public_key(destination_key.encode("utf-8")):
        raise HTTPException(status_code=422, detail="Invalid destination ECDSA public key.")

    with db_connection(request.app.state.db_path) as conn:
        conn.execute("BEGIN IMMEDIATE")
        try:
            asset = conn.execute(
                "SELECT * FROM ip_assets WHERE sha256 = ?",
                (sha256,),
            ).fetchone()
            if asset is None:
                raise HTTPException(status_code=404, detail="Asset not found.")
            current_owner = asset["current_owner_public_key"]
            signed_payload = {
                "operation": "TRANSFER",
                "sha256": sha256,
                "from_owner_public_key": current_owner,
                "to_owner_public_key": destination_key,
                "timestamp_utc": timestamp_utc,
                "nonce": body.nonce,
            }
            if not verify_signature(
                current_owner.encode("utf-8"),
                signed_payload,
                body.signature_hex,
            ):
                raise HTTPException(status_code=401, detail="Invalid current-owner signature.")
            _consume_challenge(
                conn,
                "TRANSFER",
                sha256,
                timestamp_utc,
                body.nonce,
            )
            block = request.app.state.blockchain.append_block(
                conn,
                {**signed_payload, "signature_hex": body.signature_hex},
            )
            conn.execute(
                """
                INSERT INTO ownership_events
                    (asset_sha256, event_type, previous_owner_public_key,
                     new_owner_public_key, signed_payload, signature_hex,
                     nonce, timestamp_utc, block_index)
                VALUES (?, 'TRANSFER', ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    sha256,
                    current_owner,
                    destination_key,
                    canonical_json(signed_payload),
                    body.signature_hex,
                    body.nonce,
                    timestamp_utc,
                    block.block_index,
                ),
            )
            conn.execute(
                """
                UPDATE ip_assets
                SET current_owner_public_key = ?
                WHERE sha256 = ?
                """,
                (destination_key, sha256),
            )
            conn.commit()
        except Exception:
            conn.rollback()
            raise
    return {
        "status": "transferred",
        "sha256": sha256,
        "block_index": block.block_index,
        "tx": block.block_hash,
        "current_owner_public_key": destination_key,
    }


@router.get("/verify")
def verification_portal(request: Request):
    return templates.TemplateResponse(
        request=request,
        name="verify.html",
        context={"initial_hash": request.query_params.get("hash", "")},
    )


@router.post("/verify")
async def verify_file(request: Request, file: UploadFile = File(...)):
    data = _read_upload(await file.read(MAX_UPLOAD_BYTES + 1))
    sha256 = sha256_bytes(data)
    with _db(request) as conn:
        result = _verification_result(conn, sha256)
    return result


@router.get("/verify/{sha256}")
def verify_hash(sha256: str, request: Request):
    sha256 = sha256.lower()
    if not SHA256_PATTERN.fullmatch(sha256):
        raise HTTPException(status_code=422, detail="A 64-character SHA-256 is required.")
    with _db(request) as conn:
        return _verification_result(conn, sha256)


@router.post("/similarity")
async def check_similarity(request: Request, file: UploadFile = File(...)):
    data = _read_upload(await file.read(MAX_UPLOAD_BYTES + 1))
    candidate = fingerprint(data, file.filename or "")
    with _db(request) as conn:
        matches = _similar_assets(conn, candidate)
    return {"sha256": sha256_bytes(data), "matches": matches}


@router.get("/assets")
def list_assets(request: Request):
    with _db(request) as conn:
        rows = conn.execute(
            """
            SELECT sha256, title, created_at, current_owner_public_key,
                   registration_block_index
            FROM ip_assets
            ORDER BY created_at DESC
            """
        ).fetchall()
    return {"assets": [dict(row) for row in rows]}


@router.get("/assets/{sha256}/certificate")
def certificate(sha256: str, request: Request):
    sha256 = sha256.lower()
    if not SHA256_PATTERN.fullmatch(sha256):
        raise HTTPException(status_code=422, detail="A 64-character SHA-256 is required.")
    with _db(request) as conn:
        asset = conn.execute(
            "SELECT * FROM ip_assets WHERE sha256 = ?",
            (sha256,),
        ).fetchone()
    if asset is None:
        raise HTTPException(status_code=404, detail="Asset not found.")

    portal_url = str(request.url_for("verification_portal"))
    verification_url = f"{portal_url}?{urlencode({'hash': sha256})}"
    pdf = generate_certificate(dict(asset), verification_url)
    return StreamingResponse(
        pdf,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="{sha256}-certificate.pdf"'
        },
    )
