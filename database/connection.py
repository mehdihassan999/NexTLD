"""MongoDB connection management for NexTLD."""

from contextlib import contextmanager
from typing import Iterator

from pymongo import MongoClient
from pymongo.database import Database

from config.settings import settings

_client: MongoClient | None = None


def get_client() -> MongoClient:
    """Return a shared MongoClient instance."""
    global _client
    if _client is None:
        _client = MongoClient(settings.mongo_uri, serverSelectionTimeoutMS=5000)
    return _client


def get_connection() -> Database:
    """Return the configured MongoDB database handle."""
    return get_client()[settings.mongo_db_name]


def ensure_database_exists() -> None:
    """Verify MongoDB server reachability (MongoDB creates databases lazily on first write)."""
    client = get_client()
    client.admin.command("ping")


@contextmanager
def db_session() -> Iterator[Database]:
    """Provide a MongoDB database handle as a context manager."""
    db = get_connection()
    yield db
