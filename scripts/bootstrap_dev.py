"""Create development-only credentials without overwriting an existing .env."""

import argparse
import os
import re
from pathlib import Path
from secrets import token_hex

ROOT = Path(__file__).resolve().parents[1]
SECRET_NAMES = (
    "POSTGRES_PASSWORD",
    "POSTGRES_BOOTSTRAP_PASSWORD",
    "POSTGRES_MIGRATOR_PASSWORD",
    "POSTGRES_BACKUP_PASSWORD",
    "REDIS_PASSWORD",
    "KEYCLOAK_CLIENT_SECRET",
    "KEYCLOAK_ADMIN_PASSWORD",
    "SECRET_KEY",
    "GRAFANA_ADMIN_PASSWORD",
)


def bootstrap(target: Path) -> None:
    content = (ROOT / ".env.example").read_text(encoding="utf-8")
    for name in SECRET_NAMES:
        content, count = re.subn(rf"(?m)^{name}=$", f"{name}={token_hex(32)}", content)
        if count != 1:
            raise ValueError(f"Expected one empty {name} entry in .env.example")
    (ROOT / ".agentshield" / "ollama").mkdir(parents=True, exist_ok=True, mode=0o755)
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as stream:
        stream.write(content)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--env-file", type=Path, default=ROOT / ".env")
    args = parser.parse_args()
    if not re.fullmatch(r"\.env(?:\.[a-zA-Z0-9_-]+)?", args.env_file.name) or args.env_file.name in {
        ".env.example", ".env.production",
    }:
        parser.error("Select a development .env filename")
    try:
        bootstrap(args.env_file)
    except FileExistsError:
        parser.error("The environment file already exists")
    print("Generated development credentials. Keep the environment file private.")


if __name__ == "__main__":
    main()
