import hashlib
import json

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def canonical_json(value):
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )


def generate_key_pair(password=None):
    private_key = ec.generate_private_key(ec.SECP256R1())
    encryption = (
        serialization.BestAvailableEncryption(password)
        if password
        else serialization.NoEncryption()
    )
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=encryption,
    )
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return private_pem, public_pem


def load_private_key(private_key_pem, password=None):
    private_key = serialization.load_pem_private_key(
        private_key_pem,
        password=password,
    )
    if not isinstance(private_key, ec.EllipticCurvePrivateKey):
        raise ValueError("The private key must be an ECDSA key.")
    return private_key


def public_key_pem_from_private(private_key):
    if not isinstance(private_key, ec.EllipticCurvePrivateKey):
        raise ValueError("The private key must be an ECDSA key.")
    return private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def sign_payload(private_key_pem, payload, password=None):
    private_key = (
        private_key_pem
        if isinstance(private_key_pem, ec.EllipticCurvePrivateKey)
        else load_private_key(private_key_pem, password)
    )
    return private_key.sign(
        canonical_json(payload).encode("utf-8"),
        ec.ECDSA(hashes.SHA256()),
    ).hex()


def verify_signature(public_key_pem, payload, signature_hex):
    try:
        public_key = serialization.load_pem_public_key(public_key_pem)
        if not isinstance(public_key, ec.EllipticCurvePublicKey):
            return False
        signature = bytes.fromhex(signature_hex)
        public_key.verify(
            signature,
            canonical_json(payload).encode("utf-8"),
            ec.ECDSA(hashes.SHA256()),
        )
        return True
    except (InvalidSignature, TypeError, ValueError):
        return False


def is_valid_public_key(public_key_pem):
    try:
        public_key = serialization.load_pem_public_key(public_key_pem)
    except (TypeError, ValueError):
        return False
    return isinstance(public_key, ec.EllipticCurvePublicKey)
