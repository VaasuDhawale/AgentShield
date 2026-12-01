"""Offline checkpoint signing and verification using operator-held Ed25519 keys."""

import argparse
import base64
import hmac
from collections.abc import Iterable, Iterator
from datetime import datetime, timezone
from pathlib import Path
from uuid import UUID

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from pydantic import BaseModel, ConfigDict, Field

from app.observability.contracts import GENESIS, AuditRecord, canonical_json, hash_record, utc


class Checkpoint(BaseModel):
    model_config = ConfigDict(extra="forbid")
    tenant_id: UUID | None
    sequence: int = Field(ge=1)
    record_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    signed_at: datetime
    key_id: str = Field(pattern=r"^[a-zA-Z0-9_-]{1,64}$")
    signature: str = Field(max_length=128)

    def signing_bytes(self) -> bytes:
        fields = self.model_dump(mode="json", exclude={"signature"})
        fields["signed_at"] = utc(self.signed_at).isoformat(timespec="microseconds")
        return canonical_json({"purpose": "agentshield-audit-checkpoint-v1", **fields}).encode()


def sign_checkpoint(record: AuditRecord, key_id: str, key: Ed25519PrivateKey) -> Checkpoint:
    checkpoint = Checkpoint(tenant_id=record.tenant_id, sequence=record.sequence,
                            record_hash=record.record_hash, signed_at=datetime.now(timezone.utc), key_id=key_id, signature="")
    return checkpoint.model_copy(update={"signature": base64.b64encode(key.sign(checkpoint.signing_bytes())).decode()})


def verify_chain(records: Iterable[AuditRecord], *, checkpoint: Checkpoint | None = None,
                 public_key: Ed25519PublicKey | None = None) -> AuditRecord:
    if (checkpoint is None) != (public_key is None):
        raise ValueError("A checkpoint and its independently trusted public key are both required")
    if checkpoint and public_key:
        try:
            public_key.verify(base64.b64decode(checkpoint.signature, validate=True), checkpoint.signing_bytes())
        except (InvalidSignature, ValueError):
            raise ValueError("Invalid checkpoint signature") from None
    previous_hash = GENESIS
    last = None
    matched_checkpoint = False
    for sequence, record in enumerate(records, start=1):
        if (
            record.sequence != sequence or (last is not None and record.tenant_id != last.tenant_id)
            or not hmac.compare_digest(record.previous_hash, previous_hash)
            or not hmac.compare_digest(record.record_hash, hash_record(record, previous_hash))
        ):
            raise ValueError(f"Invalid audit chain at sequence {sequence}")
        if checkpoint and sequence == checkpoint.sequence:
            if record.tenant_id != checkpoint.tenant_id or not hmac.compare_digest(record.record_hash, checkpoint.record_hash):
                raise ValueError("Audit chain diverges from the signed checkpoint")
            matched_checkpoint = True
        last, previous_hash = record, record.record_hash
    if last is None or (checkpoint and not matched_checkpoint):
        raise ValueError("Audit export is empty or ends before the signed checkpoint")
    return last


def _read(path: Path) -> Iterator[AuditRecord]:
    with path.open(encoding="utf-8") as stream:
        for line in stream:
            if line.strip():
                yield AuditRecord.model_validate_json(line)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    sign = commands.add_parser("sign")
    sign.add_argument("export", type=Path)
    sign.add_argument("--private-key", type=Path, required=True)
    sign.add_argument("--key-id", required=True)
    verify = commands.add_parser("verify")
    verify.add_argument("export", type=Path)
    for command in (sign, verify):
        command.add_argument("--checkpoint", type=Path)
        command.add_argument("--public-key", type=Path)
    args = parser.parse_args()
    try:
        anchor = Checkpoint.model_validate_json(args.checkpoint.read_text(encoding="utf-8")) if args.checkpoint else None
        key = serialization.load_pem_public_key(args.public_key.read_bytes()) if args.public_key else None
        if key is not None and not isinstance(key, Ed25519PublicKey):
            raise ValueError("An Ed25519 trusted public key is required")
        head = verify_chain(_read(args.export), checkpoint=anchor, public_key=key)
        if args.command == "sign":
            private = serialization.load_pem_private_key(args.private_key.read_bytes(), password=None)
            if not isinstance(private, Ed25519PrivateKey):
                raise ValueError("An Ed25519 private key is required")
            print(sign_checkpoint(head, args.key_id, private).model_dump_json())
        else:
            print(f"Verified {head.sequence} events" + (" against a signed checkpoint" if anchor else " without an external anchor"))
    except (OSError, TypeError, ValueError) as exc:
        parser.exit(1, f"Audit verification or signing failed ({type(exc).__name__})\n")


if __name__ == "__main__":
    main()
