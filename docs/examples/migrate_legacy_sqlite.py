import sqlite3
from contextlib import closing

from cryptography.hazmat.primitives.asymmetric import rsa
from quantaegis import Envelope

from migrate_legacy_records import (
    HYBRID_ONLY,
    LegacyOrder,
    make_legacy_order,
    migrate_order,
)


def load_order(db: sqlite3.Connection, order_id: int) -> tuple[int, LegacyOrder | bytes]:
    row = db.execute(
        "SELECT revision, format, wrapped_key, nonce, ciphertext FROM orders WHERE id = ?",
        (order_id,),
    ).fetchone()
    if row is None:
        raise LookupError("Order does not exist")
    revision, record_format, wrapped_key, nonce, ciphertext = row
    if record_format == "rsa-oaep-aes-gcm":
        return revision, LegacyOrder(wrapped_key, nonce, ciphertext)
    if record_format == "qaen-v1":
        return revision, ciphertext
    raise ValueError("Unknown record format")


# ANCHOR: replace_order
def replace_legacy_order(
    db: sqlite3.Connection, order_id: int, revision: int, envelope: bytes
) -> bool:
    with db:
        updated = db.execute(
            """
            UPDATE orders
            SET format = 'qaen-v1', revision = revision + 1,
                wrapped_key = NULL, nonce = NULL, ciphertext = ?
            WHERE id = ? AND revision = ? AND format = 'rsa-oaep-aes-gcm'
            """,
            (envelope, order_id, revision),
        ).rowcount
    return updated == 1
# ANCHOR_END: replace_order


def main(db: sqlite3.Connection) -> None:
    order_id = 42
    aad = f"order={order_id}".encode("ascii")
    legacy_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    new_public, new_secret = Envelope.generate_keypair("x-wing", policy=HYBRID_ONLY)
    original = make_legacy_order(b"ship on Friday", aad, legacy_key.public_key())
    latest = make_legacy_order(b"ship on Monday", aad, legacy_key.public_key())

    db.execute("""
        CREATE TABLE orders (
            id INTEGER PRIMARY KEY, revision INTEGER NOT NULL, format TEXT NOT NULL,
            wrapped_key BLOB, nonce BLOB, ciphertext BLOB NOT NULL
        )
    """)
    with db:
        db.execute(
            "INSERT INTO orders VALUES (?, 0, 'rsa-oaep-aes-gcm', ?, ?, ?)",
            (order_id, original.wrapped_key, original.nonce, original.ciphertext),
        )

    revision, record = load_order(db, order_id)
    candidate = migrate_order(record, aad, legacy_key, new_public, new_secret)

    # Simulate another writer committing after the worker read the row.
    with db:
        db.execute(
            """
            UPDATE orders SET revision = revision + 1,
                wrapped_key = ?, nonce = ?, ciphertext = ? WHERE id = ?
            """,
            (latest.wrapped_key, latest.nonce, latest.ciphertext, order_id),
        )
    replaced = replace_legacy_order(db, order_id, revision, candidate)
    assert not replaced
    assert load_order(db, order_id) == (revision + 1, latest)
    print("Preserved the newer row after a revision conflict")

    revision, record = load_order(db, order_id)
    replacement = migrate_order(record, aad, legacy_key, new_public, new_secret)
    replaced = replace_legacy_order(db, order_id, revision, replacement)
    assert replaced
    assert Envelope.open(new_secret, replacement, aad=aad, policy=HYBRID_ONLY) == (
        b"ship on Monday"
    )

    # A restarted worker reads and authenticates the committed envelope.
    stored_revision, stored_record = load_order(db, order_id)
    assert (stored_revision, stored_record) == (revision + 1, replacement)
    assert migrate_order(stored_record, aad, legacy_key, new_public, new_secret) == (
        replacement
    )
    print("Migrated the current row and verified the stored envelope on retry")


if __name__ == "__main__":
    with closing(sqlite3.connect(":memory:", isolation_level="DEFERRED")) as connection:
        main(connection)
