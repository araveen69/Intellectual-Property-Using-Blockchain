from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles

from blockchain import Blockchain
from database import DB_PATH
from routes import router
from storage import LocalStorage


PROJECT_DIR = Path(__file__).resolve().parent


def create_app(db_path=DB_PATH, storage=None):
    @asynccontextmanager
    async def lifespan(application):
        blockchain = Blockchain(db_path=db_path)
        blockchain.initialize()
        application.state.blockchain = blockchain
        yield

    application = FastAPI(
        title="Intellectual Property Registry",
        description="Signed IP registrations and public verification.",
        version="1.0.0",
        lifespan=lifespan,
    )
    application.state.db_path = db_path
    application.state.storage = storage or LocalStorage()
    application.include_router(router)
    application.mount(
        "/static",
        StaticFiles(directory=PROJECT_DIR / "static"),
        name="static",
    )
    return application


app = create_app()


