import os

import pytest

# UI tests must never open real windows or need a display.
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")


class MemoryKeyProvider:
    """In-memory stand-in for the OS credential vault (CI runners have none)."""

    def __init__(self, key: bytes | None = None):
        self.key = key

    def get_key(self, *, create: bool) -> bytes:
        from guihguih_cyber.vault import KeyUnavailableError

        if self.key is None:
            if not create:
                raise KeyUnavailableError("A chave de criptografia não está mais no cofre do sistema.")
            self.key = os.urandom(32)
        return self.key


@pytest.fixture
def key_provider():
    return MemoryKeyProvider()
