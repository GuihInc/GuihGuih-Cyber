import io
import os
import sqlite3

import pytest

from guihguih_cyber.quarantine import Quarantine, QuarantineError
from guihguih_cyber.storage import HistoryStore
from guihguih_cyber.vault import (
    CHUNK_SIZE,
    HEADER_SIZE,
    TAG_SIZE,
    KeyringProvider,
    KeyUnavailableError,
    StreamEncryptor,
    VaultError,
    decrypt_chunks,
)


def encrypt(key: bytes, data: bytes) -> bytes:
    buffer = io.BytesIO()
    encryptor = StreamEncryptor(key, buffer)
    for offset in range(0, len(data), 300_000):
        encryptor.write(data[offset : offset + 300_000])
    encryptor.finish()
    return buffer.getvalue()


def decrypt(key: bytes, blob: bytes) -> bytes:
    return b"".join(decrypt_chunks(key, io.BytesIO(blob)))


@pytest.mark.parametrize("size", [0, 1, CHUNK_SIZE - 1, CHUNK_SIZE, CHUNK_SIZE + 1, 2 * CHUNK_SIZE, 3 * CHUNK_SIZE + 7])
def test_round_trip_across_chunk_boundaries(size):
    key, data = os.urandom(32), os.urandom(size)
    assert decrypt(key, encrypt(key, data)) == data


def test_ciphertext_hides_plaintext_and_differs_per_encryption():
    key, data = os.urandom(32), b"synthetic fixture " * 100
    first, second = encrypt(key, data), encrypt(key, data)
    assert data[:32] not in first
    assert first != second  # fresh random salt every time


def test_tampering_is_detected():
    key, data = os.urandom(32), os.urandom(1000)
    blob = bytearray(encrypt(key, data))
    blob[HEADER_SIZE + 10] ^= 0x01
    with pytest.raises(VaultError):
        decrypt(key, bytes(blob))


def test_header_tampering_is_detected():
    key = os.urandom(32)
    blob = bytearray(encrypt(key, b"abc"))
    blob[6] ^= 0x01  # inside the salt
    with pytest.raises(VaultError):
        decrypt(key, bytes(blob))


def test_truncation_at_a_chunk_boundary_is_detected():
    key = os.urandom(32)
    blob = encrypt(key, os.urandom(2 * CHUNK_SIZE + 5))
    cut = HEADER_SIZE + (CHUNK_SIZE + TAG_SIZE)  # keep only the first chunk
    with pytest.raises(VaultError):
        decrypt(key, blob[:cut])


def test_wrong_key_and_garbage_are_rejected():
    blob = encrypt(os.urandom(32), b"secret")
    with pytest.raises(VaultError):
        decrypt(os.urandom(32), blob)
    with pytest.raises(VaultError):
        decrypt(os.urandom(32), b"not an encrypted copy at all, just text.....")


class FakeVault:
    """A keyring backend kept in memory, to exercise KeyringProvider offline."""

    @staticmethod
    def install():
        import keyring
        from keyring.backend import KeyringBackend

        class Memory(KeyringBackend):
            priority = 1

            def __init__(self):
                super().__init__()
                self.items = {}

            def get_password(self, service, username):
                return self.items.get((service, username))

            def set_password(self, service, username, password):
                self.items[(service, username)] = password

            def delete_password(self, service, username):
                self.items.pop((service, username), None)

        backend = Memory()
        keyring.set_keyring(backend)
        return backend


def test_keyring_provider_creates_once_and_reuses_the_key():
    backend = FakeVault.install()
    provider = KeyringProvider()
    with pytest.raises(KeyUnavailableError):
        provider.get_key(create=False)  # never invents a key when restoring
    key = provider.get_key(create=True)
    assert len(key) == 32
    assert provider.get_key(create=False) == key
    assert provider.get_key(create=True) == key
    assert len(backend.items) == 1


def test_keyring_provider_fails_safely_without_a_vault():
    import keyring
    from keyring.backends.fail import Keyring as FailKeyring

    keyring.set_keyring(FailKeyring())
    with pytest.raises(KeyUnavailableError, match="cofre"):
        KeyringProvider().get_key(create=True)


@pytest.fixture
def store(tmp_path):
    return HistoryStore(tmp_path / "history.sqlite3")


def test_quarantine_encrypts_at_rest_and_restores_exactly(store, tmp_path, key_provider):
    source = tmp_path / "sample.bin"
    payload = os.urandom(CHUNK_SIZE + 123)
    source.write_bytes(payload)
    quarantine = Quarantine(store, tmp_path / "q", key_provider=key_provider)

    item = quarantine.quarantine_copy(source, confirmed=True)

    assert item["encryption"] == "aes256gcm-v1"
    assert payload[:64] not in open(item["stored_path"], "rb").read()
    restored = quarantine.restore_copy(item["id"], tmp_path / "back.bin", confirmed=True)
    assert restored.read_bytes() == payload
    assert source.read_bytes() == payload


def test_quarantine_refuses_to_store_plaintext_when_the_vault_is_unavailable(store, tmp_path):
    class NoVault:
        def get_key(self, *, create):
            raise KeyUnavailableError("cofre indisponível")

    source = tmp_path / "sample.txt"
    source.write_bytes(b"x")
    quarantine = Quarantine(store, tmp_path / "q", key_provider=NoVault())
    with pytest.raises(QuarantineError, match="Nada foi copiado"):
        quarantine.quarantine_copy(source, confirmed=True)
    assert list((tmp_path / "q").iterdir()) == []
    assert quarantine.items() == []


def test_restore_fails_cleanly_when_the_key_was_lost(store, tmp_path, key_provider):
    from conftest import MemoryKeyProvider

    source = tmp_path / "sample.txt"
    source.write_bytes(b"precious")
    quarantine = Quarantine(store, tmp_path / "q", key_provider=key_provider)
    item = quarantine.quarantine_copy(source, confirmed=True)

    quarantine.key_provider = MemoryKeyProvider(key=None)  # vault wiped
    with pytest.raises(QuarantineError, match="não está mais no cofre"):
        quarantine.restore_copy(item["id"], tmp_path / "back.txt", confirmed=True)
    assert not (tmp_path / "back.txt").exists()


def test_restore_detects_a_modified_encrypted_copy(store, tmp_path, key_provider):
    source = tmp_path / "sample.txt"
    source.write_bytes(b"precious")
    quarantine = Quarantine(store, tmp_path / "q", key_provider=key_provider)
    item = quarantine.quarantine_copy(source, confirmed=True)
    with open(item["stored_path"], "r+b") as handle:
        handle.seek(HEADER_SIZE + 2)
        original = handle.read(1)
        handle.seek(HEADER_SIZE + 2)
        handle.write(bytes([original[0] ^ 0xFF]))  # always changes the byte (a fixed value matched 1 time in 256)
    with pytest.raises(QuarantineError):
        quarantine.restore_copy(item["id"], tmp_path / "back.txt", confirmed=True)


def test_copies_from_earlier_versions_stay_restorable_as_plaintext(store, tmp_path, key_provider):
    source = tmp_path / "old.txt"
    source.write_bytes(b"made by 0.3.0")
    legacy = Quarantine(store, tmp_path / "q")  # no provider: plaintext, as before
    item = legacy.quarantine_copy(source, confirmed=True)
    assert item["encryption"] == "none"

    upgraded = Quarantine(store, tmp_path / "q", key_provider=key_provider)
    restored = upgraded.restore_copy(item["id"], tmp_path / "back.txt", confirmed=True)
    assert restored.read_bytes() == b"made by 0.3.0"


def test_migration_marks_existing_rows_as_unencrypted(tmp_path):
    path = tmp_path / "v2.sqlite3"
    db = sqlite3.connect(path)
    db.execute("CREATE TABLE quarantine (id TEXT PRIMARY KEY, original_path TEXT NOT NULL, stored_path TEXT NOT NULL, sha256 TEXT NOT NULL, created_at TEXT NOT NULL, state TEXT NOT NULL)")
    db.execute("INSERT INTO quarantine VALUES('a','o','s','h','t','stored_copy')")
    db.execute("PRAGMA user_version = 2")
    db.commit()
    db.close()
    store = HistoryStore(path)
    assert store.schema_version() >= 3
    row = Quarantine(store, tmp_path / "q").items()[0]
    assert row["encryption"] == "none"
