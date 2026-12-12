"""Encryption at rest for secrets kept in the database (today: each host's own key).

PALANTIR_DATA_KEY is one Fernet key, or several separated by commas: the first encrypts, all of them decrypt, so a key
is rotated by putting the new one first. With no key set, values are stored as before (so an upgrade never locks anyone
out), and a value saved as plain text before encryption was turned on is still read as it is.
"""
from sqlalchemy import String, TypeDecorator, text, update

from core.config import settings

PREFIX = "enc:v1:"


class DataKeyMissing(RuntimeError):
    """A stored value is encrypted and PALANTIR_DATA_KEY is missing or is not the key that encrypted it."""


def _keys(raw: str) -> list:
    if not raw.strip():
        return []
    from cryptography.fernet import Fernet  # lazy: a worker without the library must still start

    return [Fernet(part.strip().encode()) for part in raw.split(",") if part.strip()]


def _fernet():
    keys = _keys(settings.PALANTIR_DATA_KEY)
    if not keys:
        return None
    from cryptography.fernet import MultiFernet

    return MultiFernet(keys)


def encrypt(value: str) -> str:
    fernet = _fernet()
    if fernet is None or value.startswith(PREFIX):
        return value
    return PREFIX + fernet.encrypt(value.encode()).decode()


def decrypt(value: str) -> str:
    if not value.startswith(PREFIX):
        return value  # saved before encryption was turned on
    fernet = _fernet()
    if fernet is None:
        raise DataKeyMissing("Stored host keys are encrypted but PALANTIR_DATA_KEY is not set")
    from cryptography.fernet import InvalidToken

    try:
        return fernet.decrypt(value[len(PREFIX):].encode()).decode()
    except InvalidToken as exc:
        raise DataKeyMissing("PALANTIR_DATA_KEY is not the key that encrypted the stored host keys") from exc


class EncryptedString(TypeDecorator):
    """Text that is encrypted when written and decrypted when read."""

    impl = String
    cache_ok = True

    def process_bind_param(self, value, dialect):
        return None if value is None else encrypt(value)

    def process_result_value(self, value, dialect):
        return None if value is None else decrypt(value)


def encrypt_stored_host_keys(session) -> int:
    """Encrypt host keys still saved as plain text. Safe to repeat; returns how many rows it changed."""
    from models.node import MonitoredNode

    if _fernet() is None:
        return 0
    plain = session.execute(
        text("SELECT id, agent_token FROM monitored_nodes WHERE agent_token IS NOT NULL AND agent_token NOT LIKE :p"),
        {"p": PREFIX + "%"},
    ).all()
    table = MonitoredNode.__table__
    for node_id, stored in plain:
        session.execute(update(table).where(table.c.id == node_id).values(agent_token=stored))  # the column type encrypts it
    session.commit()
    return len(plain)
