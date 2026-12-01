"""Safety checks for the development bootstrap and recovery CLI boundaries."""

import importlib.util
import subprocess
from pathlib import Path
from shutil import copyfile
from types import ModuleType

import pytest

ROOT = Path(__file__).resolve().parents[2]


def _script(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_development_credentials_are_distinct_and_existing_file_is_preserved(tmp_path, monkeypatch):
    script = _script("bootstrap_dev")
    copyfile(ROOT / ".env.example", tmp_path / ".env.example")
    monkeypatch.setattr(script, "ROOT", tmp_path)
    target = tmp_path / ".env"
    script.bootstrap(target)
    original = target.read_text(encoding="utf-8")
    values = dict(line.split("=", 1) for line in original.splitlines() if line and not line.startswith("#"))
    secrets = [values[name] for name in script.SECRET_NAMES]
    assert len(set(secrets)) == len(secrets)
    assert all(len(bytes.fromhex(item)) == 32 for item in secrets)
    with pytest.raises(FileExistsError):
        script.bootstrap(target)
    assert target.read_text(encoding="utf-8") == original


def test_restore_rejects_unapproved_archive_before_starting_docker(tmp_path, monkeypatch):
    script = _script("postgres_recovery")
    fixture = tmp_path / "FIXTURE.dump"
    fixture.write_bytes(b"Fixture archive")
    monkeypatch.setattr(script, "docker", lambda *_args, **_kwargs: pytest.fail("Unexpected Docker operation"))
    with pytest.raises(ValueError, match="approved archive"):
        script.restore_drill(fixture, "0" * 64, "0013")


def test_restore_failure_stops_only_the_disposable_container(tmp_path, monkeypatch):
    script = _script("postgres_recovery")
    fixture = tmp_path / "FIXTURE.dump"
    fixture.write_bytes(b"Fixture archive")
    calls = []

    def FIXTURE_docker(*args, **kwargs):
        calls.append(args)
        if "pg_restore" in args:
            assert kwargs["source"].read() == b"Fixture archive"
            raise subprocess.CalledProcessError(1, "pg_restore")

    monkeypatch.setattr(script, "docker", FIXTURE_docker)
    monkeypatch.setattr(script, "wait_for_ready", lambda _container: None)
    with pytest.raises(subprocess.CalledProcessError):
        script.restore_drill(fixture, script.digest(fixture), "0013")
    run = calls[0]
    container = run[run.index("--name") + 1]
    assert container.startswith("agentshield-restore-")
    assert run[run.index("--network") + 1] == "none"
    assert not any(flag in run for flag in ("-p", "--publish", "-v", "--volume"))
    assert calls[-1] == ("stop", "--time", "15", container)
