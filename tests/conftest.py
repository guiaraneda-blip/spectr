import socket

import pytest


@pytest.fixture(autouse=True)
def sin_red(monkeypatch):
    """Ningún test puede abrir conexiones: si algo intenta salir a la red, falla."""

    def bloqueado(*args, **kwargs):
        raise RuntimeError("Red bloqueada en los tests")

    monkeypatch.setattr(socket.socket, "connect", bloqueado)
    monkeypatch.setattr(socket, "getaddrinfo", bloqueado)
