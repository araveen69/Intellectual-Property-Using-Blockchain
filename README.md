# Intellectual Property Registry

A local-first IP registration demo with a Tkinter desktop client and a FastAPI
service. Registrations and ownership transfers are signed with ECDSA keys,
recorded in an SQLite-backed proof-of-work hash chain, and available through a
public verification endpoint and browser page.

> This is a single-node demonstrator, not a decentralized blockchain. A local
> SQLite chain does not protect records from an operator who controls the host.
> Do not treat the demo transaction hashes as external-chain transactions or
> upload confidential works to a server you do not control.

## Project structure

```text
app.py                 Tkinter desktop application entry point
server.py              FastAPI initialization and lifespan setup
routes.py              Registration, transfer, verification, and certificate API
blockchain.py          SQLite-backed blocks, mining, and chain validation
crypto_utils.py        SHA-256 and ECDSA key/signature utilities
database.py            SQLite schema, connections, and legacy-history helpers
storage.py             Local file storage and optional IPFS pinning hook
similarity.py          Text SimHash and image perceptual-hash matching
certificates.py        PDF certificate and QR generation
ui/                    Modular register, verify, history, and batch screens
templates/verify.html  Public browser verification page
static/                Public page styles and scripts
tests/                 Focused unit and API tests
requirements.txt       Runtime and test dependencies
```

## Setup

Python 3.10 or newer and a working Tk installation are required. From the
project directory, create an environment and install dependencies:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

Start the desktop UI:

```powershell
.\.venv\Scripts\python.exe app.py
```

The desktop app checks the API health endpoint and starts the local API server
automatically when it is not already running. A server it starts stops when
the desktop app closes. The auto-start uses the project's `.venv` interpreter
so it launches with the installed dependencies, even if VS Code selected
another Python environment for the UI. To run the API independently (for the
browser portal without the desktop app), start it from the project directory:

```powershell
.\.venv\Scripts\python.exe -m uvicorn server:app --host 127.0.0.1 --port 8000
```

The API's OpenAPI documentation is at `http://127.0.0.1:8000/docs`; the public
verification page is at `http://127.0.0.1:8000/verify`. Set
`IP_REGISTRY_API_URL` if the UI must connect to a different API address.
For third-party access, deploy behind HTTPS and configure the public API URL;
do not expose the development server directly to the internet.

By default, the registry database is `~/.ip_registry/registry.sqlite3` and
uploaded file bytes are stored under `~/.ip_registry/files/`. Set
`IP_REGISTRY_DB` to use another SQLite database. The UI's pre-existing local
history remains in `~/.blockchain_ip_history.db`; it is not silently promoted
to signed chain data.

## Ownership workflow

1. On the Register tab, generate an ECDSA key pair protected by a passphrase or
   load an existing PEM private key. The private key remains on the client;
   generated private keys are saved encrypted.
2. Choose a file and title. The UI computes its SHA-256, requests a short-lived
   server timestamp/nonce challenge, and signs the canonical registration
   payload with the loaded owner's private key.
3. Before submitting, the UI asks the API to compare text/image fingerprints
   and warns about likely near-duplicates. Supported text extensions are
   `.txt`, `.md`, `.rst`, and `.csv`; supported images include PNG, JPEG, GIF,
   BMP, TIFF, and WebP. Fingerprints are stored instead of extracted source
   content.
4. Transfers request a fresh challenge and require the current owner's loaded
   private key. The signature binds the asset SHA-256, current and destination
   public keys, timestamp, and unique nonce. The API rejects invalid
   signatures and replayed nonces.
5. The Verify tab, `GET /verify/{sha256}`, and the browser page return the
   original timestamp, current public key, and ordered signed ownership
   history. Upload verification uses `POST /verify`.
6. Download a PDF proof from `GET /assets/{sha256}/certificate`; the QR code
   points to the public verification page.

Each registry event is included in a locally mined block. Startup validates
the full chain. The IPFS integration is an optional `IPFSPinningHook` interface;
no IPFS credentials or pinning service are configured by default.

Run the test suite with:

```powershell
.\.venv\Scripts\python.exe -m pytest
```
