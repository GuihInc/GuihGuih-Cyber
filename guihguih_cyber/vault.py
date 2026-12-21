"""Authenticated encryption for quarantined copies.

Files are encrypted in 1 MiB chunks with AES-256-GCM, so memory stays bounded
for large files. A random per-file salt is expanded with HKDF into the file
key, which makes nonce reuse across files impossible. Every chunk is bound to
its position and to a "last chunk" flag, so reordering, truncation and
tampering are detected. The master key is kept in the operating system's
credential vault (Windows Credential Manager, macOS Keychain, Linux Secret
Service); it is never written to disk by this application.
"""

import base64
import os
import struct
from collections.abc import Iterator
from typing import BinaryIO, Protocol

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

ENCRYPTION_NONE = "none"
ENCRYPTION_V1 = "aes256gcm-v1"

MAGIC = b"GGQ1"
VERSION = 1
SALT_SIZE = 16
KEY_SIZE = 32
TAG_SIZE = 16
CHUNK_SIZE = 1024 * 1024
HEADER_SIZE = len(MAGIC) + 1 + SALT_SIZE + 4
HKDF_INFO = b"guihguih-cyber quarantine v1"


class VaultError(RuntimeError):
    """The encrypted copy is damaged, was modified, or is not in the expected format."""


class KeyUnavailableError(RuntimeError):
    """The master key cannot be read from (or created in) the OS credential vault."""


class KeyProvider(Protocol):
    def get_key(self, *, create: bool) -> bytes:
        """Return the 32-byte master key. Create it only when ``create`` is true."""
        ...


class KeyringProvider:
    """Master key stored in the OS credential vault through the ``keyring`` package."""

    SERVICE = "GuihGuihCyber"
    ACCOUNT = "quarantine-master-key-v1"

    @staticmethod
    def backend_name() -> str:
        """Name of the active vault backend, without reading any secret."""
        import keyring

        backend = keyring.get_keyring()
        return f"{type(backend).__module__}.{type(backend).__name__}"

    def get_key(self, *, create: bool) -> bytes:
        try:
            import keyring
            from keyring.errors import KeyringError

            stored = keyring.get_password(self.SERVICE, self.ACCOUNT)
            if stored is not None:
                key = base64.b64decode(stored, validate=True)
                if len(key) != KEY_SIZE:
                    raise KeyUnavailableError("A chave salva no cofre do sistema é inválida.")
                return key
            if not create:
                raise KeyUnavailableError(
                    "A chave de criptografia não está mais no cofre do sistema; as cópias criptografadas não podem ser recuperadas."
                )
            key = os.urandom(KEY_SIZE)
            keyring.set_password(self.SERVICE, self.ACCOUNT, base64.b64encode(key).decode("ascii"))
            return key
        except KeyUnavailableError:
            raise
        except (KeyringError, ValueError) as exc:
            raise KeyUnavailableError(
                "O cofre de credenciais do sistema não está disponível. A quarentena criptografada exige Windows Credential Manager, "
                f"macOS Keychain ou Linux Secret Service (GNOME Keyring/KWallet). Detalhe: {exc}"
            ) from exc


def _file_key(master: bytes, salt: bytes) -> bytes:
    if len(master) != KEY_SIZE:
        raise KeyUnavailableError("A chave mestra precisa ter 32 bytes.")
    return HKDF(algorithm=hashes.SHA256(), length=KEY_SIZE, salt=salt, info=HKDF_INFO).derive(master)


def _nonce(index: int) -> bytes:
    return index.to_bytes(12, "big")


class StreamEncryptor:
    """Write plaintext with ``write`` and call ``finish`` exactly once."""

    def __init__(self, master_key: bytes, out: BinaryIO):
        salt = os.urandom(SALT_SIZE)
        self._header = MAGIC + bytes([VERSION]) + salt + struct.pack(">I", CHUNK_SIZE)
        self._aead = AESGCM(_file_key(master_key, salt))
        self._out = out
        self._buffer = bytearray()
        self._index = 0
        out.write(self._header)

    def _emit(self, chunk: bytes, *, last: bool) -> None:
        aad = self._header + (b"\x01" if last else b"\x00")
        self._out.write(self._aead.encrypt(_nonce(self._index), chunk, aad))
        self._index += 1

    def write(self, data: bytes) -> None:
        self._buffer += data
        # Strictly greater: the final chunk is never empty unless the file is.
        while len(self._buffer) > CHUNK_SIZE:
            chunk = bytes(self._buffer[:CHUNK_SIZE])
            del self._buffer[:CHUNK_SIZE]
            self._emit(chunk, last=False)

    def finish(self) -> None:
        self._emit(bytes(self._buffer), last=True)
        self._buffer.clear()


def _read_exact(handle: BinaryIO, size: int) -> bytes:
    data = b""
    while len(data) < size:
        piece = handle.read(size - len(data))
        if not piece:
            break
        data += piece
    return data


def decrypt_chunks(master_key: bytes, handle: BinaryIO) -> Iterator[bytes]:
    """Yield verified plaintext blocks. Raises VaultError on any damage."""
    header = _read_exact(handle, HEADER_SIZE)
    if len(header) != HEADER_SIZE or header[:4] != MAGIC or header[4] != VERSION:
        raise VaultError("Formato de cópia criptografada desconhecido ou arquivo danificado.")
    salt = header[5 : 5 + SALT_SIZE]
    (chunk_size,) = struct.unpack(">I", header[5 + SALT_SIZE :])
    if chunk_size != CHUNK_SIZE:
        raise VaultError("Tamanho de bloco inesperado na cópia criptografada.")
    aead = AESGCM(_file_key(master_key, salt))
    block_size = chunk_size + TAG_SIZE
    current = _read_exact(handle, block_size)
    index = 0
    while True:
        following = _read_exact(handle, block_size) if len(current) == block_size else b""
        last = not following
        try:
            yield aead.decrypt(_nonce(index), current, header + (b"\x01" if last else b"\x00"))
        except InvalidTag as exc:
            raise VaultError("A cópia criptografada foi alterada, truncada ou usa outra chave.") from exc
        if last:
            return
        current = following
        index += 1
