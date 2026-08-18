import pytest
from pydantic import ValidationError

import app.config as config_module
from app.config import Settings

_BASE_KWARGS = dict(
    pg_dsn="postgresql://u:p@localhost/db",
    redis_url="redis://localhost:6379/0",
    jwt_secret="x" * 40,
    api_key_enc_secret="y" * 40,
)


def _settings(**overrides) -> Settings:
    return Settings(**{**_BASE_KWARGS, **overrides})  # type: ignore[arg-type]


class _FakeCompletedProcess:
    def __init__(self, stdout: str, returncode: int = 0) -> None:
        self.stdout = stdout
        self.returncode = returncode


# ── dev mode: BIND_GUARD is inert regardless of value ──────────────────

def test_dev_mode_ignores_bind_guard_and_defaults_localhost():
    for guard in ("host", "container", "off"):
        s = _settings(astronoma_env="dev", bind_guard=guard, bind_host="")
        assert s.bind_host == "127.0.0.1"


def test_dev_mode_keeps_explicit_bind_host():
    s = _settings(astronoma_env="dev", bind_guard="off", bind_host="192.168.1.5")
    assert s.bind_host == "192.168.1.5"


# ── prod + off: always refused ──────────────────────────────────────────

def test_prod_with_guard_off_refuses_to_boot():
    with pytest.raises(RuntimeError, match="BIND_GUARD=off is refused"):
        _settings(astronoma_env="prod", bind_guard="off", bind_host="100.1.2.3")


# ── prod + host: exactly the original tailscale-verification behavior ──

def test_prod_host_mode_refuses_without_tailscale_on_path(monkeypatch):
    monkeypatch.setattr(config_module.shutil, "which", lambda name: None)
    with pytest.raises(RuntimeError, match="requires tailscale on PATH"):
        _settings(astronoma_env="prod", bind_guard="host", bind_host="100.1.2.3")


def test_prod_host_mode_refuses_on_mismatch(monkeypatch):
    monkeypatch.setattr(config_module.shutil, "which", lambda name: "/usr/bin/tailscale")
    monkeypatch.setattr(
        config_module.subprocess, "run",
        lambda *a, **k: _FakeCompletedProcess("100.9.9.9\n"),
    )
    with pytest.raises(RuntimeError, match="does not match"):
        _settings(astronoma_env="prod", bind_guard="host", bind_host="100.1.2.3")


def test_prod_host_mode_refuses_when_tailscale_ip_fails(monkeypatch):
    monkeypatch.setattr(config_module.shutil, "which", lambda name: "/usr/bin/tailscale")
    monkeypatch.setattr(
        config_module.subprocess, "run",
        lambda *a, **k: _FakeCompletedProcess("", returncode=1),
    )
    with pytest.raises(RuntimeError, match="refusing to boot without a verified tailnet"):
        _settings(astronoma_env="prod", bind_guard="host", bind_host="100.1.2.3")


def test_prod_host_mode_refuses_zero_bind(monkeypatch):
    monkeypatch.setattr(config_module.shutil, "which", lambda name: "/usr/bin/tailscale")
    monkeypatch.setattr(
        config_module.subprocess, "run",
        lambda *a, **k: _FakeCompletedProcess("0.0.0.0\n"),
    )
    with pytest.raises(RuntimeError, match="refusing to bind 0.0.0.0"):
        _settings(astronoma_env="prod", bind_guard="host", bind_host="")


def test_prod_host_mode_happy_path_matching_ip(monkeypatch):
    monkeypatch.setattr(config_module.shutil, "which", lambda name: "/usr/bin/tailscale")
    monkeypatch.setattr(
        config_module.subprocess, "run",
        lambda *a, **k: _FakeCompletedProcess("100.1.2.3\n"),
    )
    s = _settings(astronoma_env="prod", bind_guard="host", bind_host="100.1.2.3")
    assert s.bind_host == "100.1.2.3"


def test_prod_host_mode_happy_path_autofills_empty_bind_host(monkeypatch):
    monkeypatch.setattr(config_module.shutil, "which", lambda name: "/usr/bin/tailscale")
    monkeypatch.setattr(
        config_module.subprocess, "run",
        lambda *a, **k: _FakeCompletedProcess("100.1.2.3\n"),
    )
    s = _settings(astronoma_env="prod", bind_guard="host", bind_host="")
    assert s.bind_host == "100.1.2.3"


def test_prod_host_mode_uses_real_subprocess_timeout_default(monkeypatch):
    """Confirms the call shape (list argv, capture_output, text, timeout) is
    unchanged from the original implementation."""
    captured = {}

    def fake_run(argv, **kwargs):
        captured["argv"] = argv
        captured["kwargs"] = kwargs
        return _FakeCompletedProcess("100.1.2.3\n")

    monkeypatch.setattr(config_module.shutil, "which", lambda name: "/usr/bin/tailscale")
    monkeypatch.setattr(config_module.subprocess, "run", fake_run)
    _settings(astronoma_env="prod", bind_guard="host", bind_host="100.1.2.3")

    assert captured["argv"] == ["/usr/bin/tailscale", "ip", "-4"]
    assert captured["kwargs"]["capture_output"] is True
    assert captured["kwargs"]["text"] is True
    assert isinstance(captured["kwargs"]["timeout"], int | float)


# ── prod + container: containerization check + 0.0.0.0 bind ────────────

def test_prod_container_mode_refuses_outside_a_container(monkeypatch):
    monkeypatch.setattr(config_module, "running_in_container", lambda: False)
    with pytest.raises(RuntimeError, match="requires the process to actually be"):
        _settings(astronoma_env="prod", bind_guard="container", bind_host="100.1.2.3")


def test_prod_container_mode_happy_path_binds_zero(monkeypatch):
    monkeypatch.setattr(config_module, "running_in_container", lambda: True)
    s = _settings(astronoma_env="prod", bind_guard="container", bind_host="100.1.2.3")
    assert s.bind_host == "0.0.0.0"


def test_prod_container_mode_ignores_bind_host_input_entirely(monkeypatch):
    """Unlike host mode, container mode doesn't compare/preserve BIND_HOST —
    it's meaningless inside the container's own namespace."""
    monkeypatch.setattr(config_module, "running_in_container", lambda: True)
    s = _settings(astronoma_env="prod", bind_guard="container", bind_host="")
    assert s.bind_host == "0.0.0.0"


def test_prod_container_mode_never_calls_tailscale(monkeypatch):
    monkeypatch.setattr(config_module, "running_in_container", lambda: True)

    def boom(*a, **k):
        raise AssertionError("tailscale should never be invoked in container mode")

    monkeypatch.setattr(config_module.subprocess, "run", boom)
    s = _settings(astronoma_env="prod", bind_guard="container", bind_host="100.1.2.3")
    assert s.bind_host == "0.0.0.0"


# ── field-level validation ──────────────────────────────────────────────

def test_bind_guard_rejects_unknown_value():
    with pytest.raises(ValidationError):
        _settings(astronoma_env="dev", bind_guard="nonsense")


def test_bind_guard_defaults_to_host(monkeypatch):
    # no bind_guard passed at all; the default must resolve to "host" and
    # enforce it under prod. Asserting the host-mode-specific message (not
    # just "raises RuntimeError") is what proves the default is "host" and
    # not silently "off" or "container".
    monkeypatch.setattr(config_module.shutil, "which", lambda name: None)
    with pytest.raises(RuntimeError, match="requires tailscale on PATH"):
        _settings(astronoma_env="prod", bind_host="100.1.2.3")
