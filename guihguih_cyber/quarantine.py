"""Reversible, encrypted quarantine. Copying keeps the source; moving removes it only after the verified copy exists."""

import errno
import hashlib
import os
import stat
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .storage import HistoryStore
from .vault import ENCRYPTION_NONE, ENCRYPTION_V1, KeyProvider, KeyUnavailableError, StreamEncryptor, VaultError, decrypt_chunks


class QuarantineError(RuntimeError):
    pass


class Quarantine:
    """Copy-based quarantine.

    With a ``key_provider`` new copies are encrypted at rest (AES-256-GCM, key
    in the OS vault) and quarantining fails when the key is unavailable, rather
    than silently storing plaintext. Without one, copies are stored in plaintext
    (tests and legacy use only; the desktop app always passes a provider).
    Copies made by earlier versions stay readable as plaintext.
    """

    def __init__(self, store: HistoryStore, directory: Path | None = None, key_provider: KeyProvider | None = None):
        self.store = store
        self.directory = directory or store.path.parent / "quarantine"
        self.directory.mkdir(parents=True, exist_ok=True)
        self.key_provider = key_provider

    def _plain_blocks(self, path: Path, encryption: str) -> Iterator[bytes]:
        """Yield the original content of a stored copy, decrypting when needed."""
        if encryption == ENCRYPTION_NONE:
            with path.open("rb") as handle:
                yield from iter(lambda: handle.read(1024 * 1024), b"")
            return
        if encryption != ENCRYPTION_V1:
            raise QuarantineError("Formato de proteção da cópia não suportado por esta versão.")
        if self.key_provider is None:
            raise QuarantineError("Esta cópia está criptografada e nenhum cofre de chaves está configurado.")
        try:
            key = self.key_provider.get_key(create=False)
            with path.open("rb") as handle:
                yield from decrypt_chunks(key, handle)
        except (KeyUnavailableError, VaultError) as exc:
            raise QuarantineError(str(exc)) from exc

    def _hash(self, path: Path, encryption: str = ENCRYPTION_NONE) -> str:
        digest = hashlib.sha256()
        for block in self._plain_blocks(path, encryption):
            digest.update(block)
        return digest.hexdigest()

    def items(self, *, include_purged: bool = False) -> list[dict]:
        query = "SELECT * FROM quarantine"
        if not include_purged:
            query += " WHERE state != 'purged'"
        db = self.store._connect()
        try:
            return [dict(row) for row in db.execute(query + " ORDER BY created_at DESC")]
        finally:
            db.close()

    def quarantine_copy(
        self,
        source: Path | str,
        *,
        confirmed: bool,
        remove_original: bool = False,
        expected_sha256: str | None = None,
    ) -> dict:
        """Store a verified copy. With ``remove_original`` the source is then moved out of its place.

        The original is removed only after the copy was decrypted and matched, only when
        the file still has the SHA-256 that was flagged (``expected_sha256``) and only if
        the path still points to the very same file (device, inode, size, mtime). If any
        check fails nothing is removed. Removal can still fail (file in use, no permission):
        the copy stays registered and ``original_removed`` is False. Restoring puts it back.
        """
        if not confirmed:
            raise QuarantineError("Confirmação explícita necessária")
        source = Path(source).expanduser().absolute()
        try:
            source_info = source.lstat()
        except OSError as exc:
            raise QuarantineError(f"Origem indisponível: {exc}") from exc
        if not stat.S_ISREG(source_info.st_mode):
            raise QuarantineError("A origem precisa ser um arquivo regular, sem symlink")
        encryption = ENCRYPTION_NONE
        key = b""
        if self.key_provider is not None:
            try:
                key = self.key_provider.get_key(create=True)
            except KeyUnavailableError as exc:
                raise QuarantineError(f"{exc} Nada foi copiado.") from exc
            encryption = ENCRYPTION_V1
        item_id = uuid.uuid4().hex
        destination = self.directory / f"{item_id}.quarantined"
        try:
            flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
            source_fd = os.open(source, flags)
            source_digest = hashlib.sha256()
            with os.fdopen(source_fd, "rb") as src, destination.open("xb") as dst:
                before = os.fstat(src.fileno())
                if not stat.S_ISREG(before.st_mode):
                    raise QuarantineError("A origem deixou de ser arquivo regular")
                encryptor = StreamEncryptor(key, dst) if encryption == ENCRYPTION_V1 else None
                for block in iter(lambda: src.read(1024 * 1024), b""):
                    source_digest.update(block)
                    if encryptor:
                        encryptor.write(block)
                    else:
                        dst.write(block)
                if encryptor:
                    encryptor.finish()
                after_fd = os.fstat(src.fileno())
                dst.flush()
                os.fsync(dst.fileno())
            after_path = source.lstat()
            copied_hash = self._hash(destination, encryption)  # decrypts: proves the copy is recoverable
            content_changed = (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) != (
                after_fd.st_dev, after_fd.st_ino, after_fd.st_size, after_fd.st_mtime_ns)
            path_swapped = (before.st_dev, before.st_ino) != (after_path.st_dev, after_path.st_ino)
            if content_changed or path_swapped or copied_hash != source_digest.hexdigest():
                destination.unlink(missing_ok=True)
                raise QuarantineError("O arquivo mudou durante a cópia; nenhuma ação aplicada")
            if expected_sha256 is not None and copied_hash != expected_sha256.lower():
                destination.unlink(missing_ok=True)
                raise QuarantineError("O arquivo não é mais o que foi detectado (hash diferente); nenhuma ação aplicada")
            destination.chmod(stat.S_IRUSR | stat.S_IWUSR)
            row: dict[str, Any] = {
                "id": item_id,
                "original_path": str(source),
                "stored_path": str(destination),
                "sha256": copied_hash,
                "created_at": datetime.now(UTC).isoformat(),
                "state": "stored_copy",
                "encryption": encryption,
            }
            db = self.store._connect()
            try:
                db.execute(
                    "INSERT INTO quarantine(id, original_path, stored_path, sha256, created_at, state, encryption) "
                    "VALUES(:id, :original_path, :stored_path, :sha256, :created_at, :state, :encryption)",
                    row,
                )
                # Same transaction as the row, so a failed audit never leaves a
                # registered item without trail (and the except below cleans up).
                db.execute(
                    "INSERT INTO quarantine_audit(created_at, item_id, action, detail) VALUES(?, ?, 'quarantined', ?)",
                    (row["created_at"], item_id, row["original_path"]),
                )
                db.commit()
            finally:
                db.close()
        except Exception:
            destination.unlink(missing_ok=True)
            raise
        row["original_removed"] = False
        if remove_original:
            row["original_removed"] = self._remove_original(source, before, item_id)
        return row

    def _remove_original(self, source: Path, identity: os.stat_result, item_id: str) -> bool:
        try:
            now = source.lstat()
            if (now.st_dev, now.st_ino, now.st_size, now.st_mtime_ns) != (
                identity.st_dev, identity.st_ino, identity.st_size, identity.st_mtime_ns):
                self.store.add_quarantine_audit(item_id, "original_kept", "o arquivo mudou depois da cópia")
                return False
            source.unlink()
        except OSError as exc:
            self.store.add_quarantine_audit(item_id, "original_kept", f"{type(exc).__name__}: {exc}")
            return False
        self.store.add_quarantine_audit(item_id, "original_removed", str(source))
        return True

    def restore_copy(self, item_id: str, destination: Path | str, *, confirmed: bool) -> Path:
        if not confirmed:
            raise QuarantineError("Confirmação explícita necessária")
        row = next((item for item in self.items() if item["id"] == item_id), None)
        if row is None or row["state"] != "stored_copy":
            raise QuarantineError("Item de quarentena não encontrado")
        source = Path(row["stored_path"])
        encryption = row.get("encryption", ENCRYPTION_NONE)
        if self._hash(source, encryption) != row["sha256"]:
            raise QuarantineError("Hash da cópia não confere; restauração interrompida")
        target = Path(destination).expanduser().absolute()
        target.parent.mkdir(parents=True, exist_ok=True)
        temporary = target.with_name(target.name + f".{uuid.uuid4().hex}.tmp")
        try:
            digest = hashlib.sha256()
            with temporary.open("xb") as out:
                for block in self._plain_blocks(source, encryption):
                    digest.update(block)
                    out.write(block)
            if digest.hexdigest() != row["sha256"]:
                raise QuarantineError("Hash da restauração não confere")
            # Hard-link publication is atomic and fails if another process created target.
            try:
                os.link(temporary, target)
            except FileExistsError as exc:
                raise QuarantineError("Destino já existe; escolha outro caminho para evitar sobrescrita") from exc
            except OSError as exc:
                if exc.errno == errno.EEXIST:
                    raise QuarantineError("Destino já existe; escolha outro caminho para evitar sobrescrita") from exc
                raise QuarantineError(f"O sistema de arquivos não permite restauração atômica segura: {exc}") from exc
            self.store.add_quarantine_audit(item_id, "restored", str(target))
            return target
        finally:
            temporary.unlink(missing_ok=True)

    def purge_copy(self, item_id: str, *, confirmed: bool) -> None:
        """Delete only the quarantine copy after explicit confirmation.

        The original file is never touched. The row and audit trail are kept,
        with state ``purged``, so the history stays complete.
        """
        if not confirmed:
            raise QuarantineError("Confirmação explícita necessária")
        row = next((item for item in self.items() if item["id"] == item_id), None)
        if row is None:
            raise QuarantineError("Item de quarentena não encontrado")
        stored = Path(row["stored_path"])
        if stored.parent.resolve() != self.directory.resolve():
            raise QuarantineError("Cópia fora do diretório de quarentena; exclusão recusada")
        stored.unlink(missing_ok=True)
        db = self.store._connect()
        try:
            db.execute("UPDATE quarantine SET state = 'purged' WHERE id = ?", (item_id,))
            db.commit()
        finally:
            db.close()
        self.store.add_quarantine_audit(item_id, "purged", row["original_path"])
