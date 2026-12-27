import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timezone

from database import DB_PATH, db_connection, initialize_database


GENESIS_PREVIOUS_HASH = "0" * 64


@dataclass(frozen=True)
class Block:
    block_index: int
    timestamp_utc: str
    previous_hash: str
    payload_json: str
    nonce: int
    difficulty: int
    block_hash: str

    @classmethod
    def from_row(cls, row):
        return cls(**dict(row))

    def payload(self):
        return json.loads(self.payload_json)


class Blockchain:
    def __init__(self, db_path=None, difficulty=2):
        self.db_path = db_path or DB_PATH
        if difficulty < 0:
            raise ValueError("Mining difficulty cannot be negative.")
        self.difficulty = difficulty

    @staticmethod
    def _hash_header(
        block_index,
        timestamp_utc,
        previous_hash,
        payload_json,
        nonce,
        difficulty,
    ):
        header = json.dumps(
            {
                "block_index": block_index,
                "timestamp_utc": timestamp_utc,
                "previous_hash": previous_hash,
                "payload_json": payload_json,
                "nonce": nonce,
                "difficulty": difficulty,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        return hashlib.sha256(header.encode("utf-8")).hexdigest()

    def initialize(self):
        initialize_database(self.db_path)
        with db_connection(self.db_path) as conn:
            if conn.execute("SELECT 1 FROM blocks LIMIT 1").fetchone() is None:
                conn.execute("BEGIN IMMEDIATE")
                try:
                    self.append_block(conn, {"type": "GENESIS"})
                    conn.commit()
                except Exception:
                    conn.rollback()
                    raise
        if not self.validate_chain():
            raise RuntimeError("The persisted blockchain failed validation.")

    def append_block(self, conn, payload):
        previous = conn.execute(
            """
            SELECT block_index, block_hash
            FROM blocks
            ORDER BY block_index DESC LIMIT 1
            """
        ).fetchone()
        if previous is None:
            block_index = 0
            previous_hash = GENESIS_PREVIOUS_HASH
            difficulty = 0
        else:
            block_index = previous["block_index"] + 1
            previous_hash = previous["block_hash"]
            difficulty = self.difficulty

        timestamp_utc = datetime.now(timezone.utc).isoformat()
        payload_json = json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        )
        nonce = 0
        while True:
            block_hash = self._hash_header(
                block_index,
                timestamp_utc,
                previous_hash,
                payload_json,
                nonce,
                difficulty,
            )
            if block_hash.startswith("0" * difficulty):
                break
            nonce += 1

        conn.execute(
            """
            INSERT INTO blocks
                (block_index, timestamp_utc, previous_hash, payload_json,
                 nonce, difficulty, block_hash)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                block_index,
                timestamp_utc,
                previous_hash,
                payload_json,
                nonce,
                difficulty,
                block_hash,
            ),
        )
        return Block(
            block_index=block_index,
            timestamp_utc=timestamp_utc,
            previous_hash=previous_hash,
            payload_json=payload_json,
            nonce=nonce,
            difficulty=difficulty,
            block_hash=block_hash,
        )

    def validate_chain(self):
        with db_connection(self.db_path) as conn:
            rows = conn.execute(
                "SELECT * FROM blocks ORDER BY block_index"
            ).fetchall()
        if not rows:
            return False

        previous_hash = GENESIS_PREVIOUS_HASH
        for expected_index, row in enumerate(rows):
            block = Block.from_row(row)
            if block.block_index != expected_index:
                return False
            if block.previous_hash != previous_hash:
                return False
            if block.difficulty < 0:
                return False
            computed_hash = self._hash_header(
                block.block_index,
                block.timestamp_utc,
                block.previous_hash,
                block.payload_json,
                block.nonce,
                block.difficulty,
            )
            if computed_hash != block.block_hash:
                return False
            if not computed_hash.startswith("0" * block.difficulty):
                return False
            previous_hash = block.block_hash
        return True

    def get_block(self, block_index):
        with db_connection(self.db_path) as conn:
            row = conn.execute(
                "SELECT * FROM blocks WHERE block_index = ?",
                (block_index,),
            ).fetchone()
        return Block.from_row(row) if row else None

    def latest_block(self):
        with db_connection(self.db_path) as conn:
            row = conn.execute(
                "SELECT * FROM blocks ORDER BY block_index DESC LIMIT 1"
            ).fetchone()
        return Block.from_row(row) if row else None
