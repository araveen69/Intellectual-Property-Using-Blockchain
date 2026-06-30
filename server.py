from fastapi import FastAPI, UploadFile
from datetime import datetime
from Crypto.Hash import keccak

app = FastAPI()
database = {}

def generate_hash(file_bytes):
    k = keccak.new(digest_bits=256)
    k.update(file_bytes)
    return k.hexdigest()

@app.post("/register")
async def register(file: UploadFile):
    content = await file.read()
    hash_value = generate_hash(content)

    if hash_value in database:
        return {
            "status": "exists",
            "hash": hash_value,
            "tx": "0xDEMO_TX"
        }

    database[hash_value] = {
        "owner": "0xUSER",
        "timestamp": str(datetime.now())
    }

    return {
        "status": "registered",
        "hash": hash_value,
        "tx": "0xDEMO_TX"
    }

@app.get("/verify/{hash_value}")
def verify(hash_value: str):
    if hash_value in database:
        return {
            "verified": True,
            "owner": database[hash_value]["owner"],
            "timestamp": database[hash_value]["timestamp"]
        }
    return {"verified": False}


