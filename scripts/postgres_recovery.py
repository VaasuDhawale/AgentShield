"""Export a protected PostgreSQL backup or verify it in a disposable container."""

import argparse
import hashlib
import hmac
import os
import re
import subprocess
import time
from pathlib import Path
from secrets import token_hex
from typing import BinaryIO
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[1]
POSTGRES_IMAGE = "postgres:16.16-alpine3.24@sha256:f2f98726820d0342055351c6e9d36e705f5bfffb3dd53ff556325114b08afb6d"
RESTORE_DB = "agentshield_restore_drill"
BOOTSTRAP_ROLE = "agentshield_bootstrap"


def docker(*args: str, source: BinaryIO | None = None, silent: bool = False,
           env: dict[str, str] | None = None) -> None:
    subprocess.run(["docker", *args], cwd=ROOT, stdin=source, env=env,
                   stdout=subprocess.DEVNULL if silent else None, check=True)


def digest(archive: Path) -> str:
    with archive.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def backup(archive: Path, env_file: Path) -> None:
    archive.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd = os.open(archive, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as output:
            subprocess.run([
                "docker", "compose", "--env-file", str(env_file), "-f", str(ROOT / "docker-compose.yml"),
                "--profile", "development", "exec", "-T", "postgres", "sh", "-ec",
                'test -n "$AGENTSHIELD_BACKUP_DB_PASSWORD"; '
                'export PGPASSWORD="$AGENTSHIELD_BACKUP_DB_PASSWORD"; '
                'exec pg_dump -w -h 127.0.0.1 -U agentshield_backup -d "$POSTGRES_DB" --format=custom',
            ], cwd=ROOT, stdout=output, check=True)
        if archive.stat().st_size == 0:
            raise RuntimeError("PostgreSQL produced an empty archive")
    except BaseException:
        archive.unlink(missing_ok=True)
        raise
    print(f"Backup SHA-256 {digest(archive)}")


def wait_for_ready(container: str) -> None:
    deadline = time.monotonic() + 90
    while time.monotonic() < deadline:
        result = subprocess.run([
            "docker", "exec", container, "pg_isready", "-q", "-h", "127.0.0.1", "-U", BOOTSTRAP_ROLE, "-d", RESTORE_DB,
        ], cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
        if result.returncode == 0:
            return
        time.sleep(2)
    raise RuntimeError("Disposable PostgreSQL did not become ready")


def restore_drill(archive: Path, expected_sha256: str, revision: str, expected_tenants: int | None = None) -> None:
    if not re.fullmatch(r"[A-Za-z0-9_]{1,128}", revision):
        raise ValueError("The expected Alembic revision is invalid")
    if expected_tenants is not None and expected_tenants < 0:
        raise ValueError("The expected tenant count cannot be negative")
    with archive.open("rb") as source:
        if not re.fullmatch(r"[0-9a-f]{64}", expected_sha256) or not hmac.compare_digest(
            hashlib.file_digest(source, "sha256").hexdigest(), expected_sha256,
        ):
            raise ValueError("The backup SHA-256 does not match the approved archive")
        source.seek(0)
        _restore_verified_archive(source, revision, expected_tenants)


def _restore_verified_archive(source: BinaryIO, revision: str, expected_tenants: int | None) -> None:
    container = f"agentshield-restore-{uuid4().hex}"
    credentials = {
        "POSTGRES_PASSWORD": token_hex(32),
        "AGENTSHIELD_APP_DB_PASSWORD": token_hex(32),
        "AGENTSHIELD_MIGRATOR_DB_PASSWORD": token_hex(32),
        "AGENTSHIELD_BACKUP_DB_PASSWORD": token_hex(32),
    }
    flags = [arg for key in credentials for arg in ("--env", key)]
    docker("run", "--detach", "--rm", "--name", container, "--network", "none", "--user", "postgres",
           "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true", "--memory", "1g", "--cpus", "2",
           "--pids-limit", "128", "--tmpfs", "/var/lib/postgresql/data:rw,noexec,nosuid,nodev,size=1g,mode=1777",
           "--env", "PGDATA=/var/lib/postgresql/data/pgdata", "--env", f"POSTGRES_USER={BOOTSTRAP_ROLE}",
           "--env", f"POSTGRES_DB={RESTORE_DB}", *flags, POSTGRES_IMAGE,
           env={**os.environ, **credentials}, silent=True)
    try:
        wait_for_ready(container)
        with (ROOT / "infrastructure/docker/init-db.sql").open("rb") as schema:
            docker("exec", "-i", container, "psql", "-X", "-q", "-U", BOOTSTRAP_ROLE,
                   "-d", RESTORE_DB, "-v", "ON_ERROR_STOP=1", "-f", "-", source=schema, silent=True)
        docker("exec", "-i", container, "pg_restore", "--exit-on-error", "--single-transaction",
               "-U", BOOTSTRAP_ROLE, "-d", RESTORE_DB, source=source)
        verified = subprocess.check_output([
            "docker", "exec", container, "psql", "-XAt", "-U", BOOTSTRAP_ROLE, "-d", RESTORE_DB,
            "-v", "ON_ERROR_STOP=1", "-c",
            "SELECT version_num FROM alembic_version; "
            "SELECT relrowsecurity AND relforcerowsecurity AND "
            "has_table_privilege('agentshield_app', 'public.approvals', 'SELECT') "
            "FROM pg_class WHERE oid = 'public.approvals'::regclass; "
            "SELECT count(*) FROM public.tenants;",
        ], cwd=ROOT, text=True).splitlines()
        if len(verified) != 3 or verified[:2] != [revision, "t"] or not verified[2].isdecimal():
            raise RuntimeError("Restore verification failed the revision or approval RLS checks")
        if expected_tenants is not None and int(verified[2]) != expected_tenants:
            raise RuntimeError("Restored tenant count did not match the expected snapshot")
        print(f"Verified PostgreSQL restore at revision {revision} with {verified[2]} tenant records")
    finally:
        docker("stop", "--time", "15", container, silent=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    export = commands.add_parser("backup")
    export.add_argument("--output", type=Path, required=True)
    export.add_argument("--env-file", type=Path, default=ROOT / ".env")
    restore = commands.add_parser("restore-drill")
    restore.add_argument("--archive", type=Path, required=True)
    restore.add_argument("--sha256", required=True)
    restore.add_argument("--revision", required=True)
    restore.add_argument("--expected-tenants", type=int)
    restore.add_argument("--confirm-isolated", action="store_true", required=True)
    args = parser.parse_args()
    try:
        if args.command == "backup":
            backup(args.output.absolute(), args.env_file.absolute())
        else:
            restore_drill(args.archive.absolute(), args.sha256.lower(), args.revision, args.expected_tenants)
    except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError) as exc:
        parser.exit(1, f"PostgreSQL operation failed ({type(exc).__name__})\n")


if __name__ == "__main__":
    main()
