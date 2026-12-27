import hashlib
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol


class IPFSPinningHook(Protocol):
    def pin_file(self, path: Path) -> str:
        """Pin a local file and return its CID."""


@dataclass(frozen=True)
class StoredFile:
    uri: str
    local_path: Path
    cid: str | None = None


class LocalStorage:
    def __init__(self, root=None, pin_hook=None):
        self.root = Path(
            root or (Path.home() / ".ip_registry" / "files")
        ).expanduser()
        self.pin_hook = pin_hook

    def save(self, data, sha256):
        if len(sha256) != 64 or any(c not in "0123456789abcdef" for c in sha256):
            raise ValueError("A lowercase SHA-256 digest is required.")
        if hashlib.sha256(data).hexdigest() != sha256:
            raise ValueError("File content does not match its SHA-256 digest.")
        self.root.mkdir(parents=True, exist_ok=True)
        destination = self.root / sha256
        if not destination.exists():
            temporary = destination.with_suffix(".tmp")
            temporary.write_bytes(data)
            temporary.replace(destination)
        cid = self.pin_hook.pin_file(destination) if self.pin_hook else None
        return StoredFile(
            uri=f"ipfs://{cid}" if cid else destination.as_uri(),
            local_path=destination,
            cid=cid,
        )
