"""Cloud-compatible Pro codes and authenticated storage for credentials."""

import argparse
import base64
import hmac
import os
from pathlib import Path
import re
import secrets
import tempfile
import time


SECRET_PREFIX = "enc:v1:"
PRO_CODE = re.compile(
    r"((?:IDPRO|INFER-PRO)-([1-9][0-9]{0,9})(?:-[0-9a-f]{32})?)-([0-9a-f]{64})"
)


def parse_secret(raw: str) -> bytes:
    if not re.fullmatch(r"[0-9a-fA-F]{64}", raw):
        raise ValueError("App and license secrets must be 64 hexadecimal characters.")
    return bytes.fromhex(raw)


def load_master_secret(path: str | Path) -> bytes:
    """Read the configured key or atomically create a local key file."""
    configured = os.environ.get("INFERDIFF_APP_SECRET")
    if configured is not None:
        return parse_secret(configured)
    path = Path(path)
    try:
        return parse_secret(path.read_text(encoding="ascii").strip())
    except FileNotFoundError:
        pass

    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".secret-", delete=False) as handle:
            temporary = Path(handle.name)
            handle.write(secrets.token_hex(32).encode("ascii"))
            handle.flush()
            os.fsync(handle.fileno())
        if os.name == "nt":
            # Windows rename fails if the destination exists and works on exFAT.
            try:
                temporary.rename(path)
            except FileExistsError:
                pass
        else:
            _publish_unix(temporary, path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
    return parse_secret(path.read_text(encoding="ascii").strip())


def _publish_unix(temporary: Path, path: Path) -> None:
    import fcntl

    directory = os.open(path.parent, os.O_RDONLY)
    try:
        fcntl.flock(directory, fcntl.LOCK_EX)
        if not path.exists():
            temporary.replace(path)
            os.fsync(directory)
    finally:
        os.close(directory)


def _derive(key: bytes, purpose: bytes) -> bytes:
    return hmac.digest(key, b"inferdiff-cloud/" + purpose, "sha256")


def _xor_keystream(key: bytes, nonce: bytes, value: bytes) -> bytes:
    blocks = (
        hmac.digest(key, nonce + counter.to_bytes(8, "big"), "sha256")
        for counter in range((len(value) + 31) // 32)
    )
    return bytes(left ^ right for left, right in zip(value, b"".join(blocks)))


def _secret_tag(key: bytes, context: str, packet: bytes) -> bytes:
    binding = context.encode("utf-8")
    authenticated = len(binding).to_bytes(4, "big") + binding + packet
    return hmac.digest(_derive(key, b"secret/v1/auth"), authenticated, "sha256")


def encrypt_secret(key: bytes, value: str, *, context: str = "") -> str:
    nonce = secrets.token_bytes(16)
    stream_key = _derive(key, b"secret/v1/stream")
    packet = nonce + _xor_keystream(stream_key, nonce, value.encode("utf-8"))
    return SECRET_PREFIX + base64.urlsafe_b64encode(packet + _secret_tag(key, context, packet)).decode("ascii")


def decrypt_secret(key: bytes, value: str, *, context: str = "") -> str:
    """Authenticate both the envelope and its owning storage context."""
    try:
        if not isinstance(value, str) or not value.startswith(SECRET_PREFIX):
            raise ValueError
        encoded = value[len(SECRET_PREFIX):]
        raw = base64.b64decode(encoded, altchars=b"-_", validate=True)
        packet, tag = raw[:-32], raw[-32:]
        if (
            len(packet) < 16 or base64.urlsafe_b64encode(raw).decode("ascii") != encoded
            or not hmac.compare_digest(tag, _secret_tag(key, context, packet))
        ):
            raise ValueError
        stream_key = _derive(key, b"secret/v1/stream")
        return _xor_keystream(stream_key, packet[:16], packet[16:]).decode("utf-8")
    except ValueError:
        raise ValueError("Could not authenticate saved secret.") from None


def license_signing_secret(master_secret: bytes) -> bytes:
    """Return the raw secret from which the Cloud signing key is derived."""
    value = os.environ.get("INFERDIFF_LICENSE_SECRET")
    return master_secret if value is None else parse_secret(value)


def issue_pro_code(secret: bytes, expiry: int) -> str:
    if type(expiry) is not int or not 1 <= expiry <= 9_999_999_999:
        raise ValueError("Expiry must be a valid Unix timestamp in seconds.")
    message = f"IDPRO-{expiry}-{secrets.token_hex(16)}"
    tag = hmac.digest(_derive(secret, b"license/v1"), message.encode("ascii"), "sha256")
    return f"{message}-{tag.hex()}"


def verify_pro_code(code: str, secret: bytes, now: float | None = None) -> int:
    normalized = code.strip().lower()
    for prefix in ("idpro-", "infer-pro-"):
        if normalized.startswith(prefix):
            normalized = prefix.upper() + normalized[len(prefix):]
            break
    match = PRO_CODE.fullmatch(normalized)
    if match:
        expiry = int(match[2])
        expected = hmac.digest(_derive(secret, b"license/v1"), match[1].encode("ascii"), "sha256").hex()
        if hmac.compare_digest(expected, match[3]) and expiry > (time.time() if now is None else now):
            return expiry
    raise ValueError("Invalid or expired Pro activation code.")


def main() -> None:
    parser = argparse.ArgumentParser(description="Issue a Cloud-compatible Pro activation code.")
    commands = parser.add_subparsers(dest="command", required=True)
    issue = commands.add_parser("issue")
    issue.add_argument("--days", type=int, default=30)
    issue.add_argument("--secret-file", type=Path)
    args = parser.parse_args()
    if not 1 <= args.days <= 3650:
        parser.error("Days must be between 1 and 3650.")
    try:
        master = b""
        if "INFERDIFF_LICENSE_SECRET" not in os.environ:
            path = args.secret_file or Path(os.environ.get("INFERDIFF_DATA_DIR") or "data") / "app.secret"
            master = load_master_secret(path)
        print(issue_pro_code(license_signing_secret(master), int(time.time()) + args.days * 86400))
    except (OSError, ValueError):
        parser.error("Could not load a valid app or license secret.")


if __name__ == "__main__":
    main()
