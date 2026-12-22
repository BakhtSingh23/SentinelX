"""Pure PCAP upload validation (zero DB/Redis imports for fast isolated testing)."""

from __future__ import annotations

import hashlib
import re
import uuid
from pathlib import Path

# Magic headers for libpcap (LE/BE, µs/ns) and pcapng.
_PCAP_MAGIC_PREFIXES: tuple[bytes, ...] = (
    b"\xd4\xc3\xb2\xa1",  # pcap little-endian, microsecond
    b"\xa1\xb2\xc3\xd4",  # pcap big-endian, microsecond
    b"\x4d\x3c\xb2\xa1",  # pcap little-endian, nanosecond
    b"\xa1\xb2\x3c\x4d",  # pcap big-endian, nanosecond
    b"\x0a\x0d\x0d\x0a",  # pcapng section header block
)

_ALLOWED_EXTENSIONS: frozenset[str] = frozenset({".pcap", ".pcapng", ".cap"})
_SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._-]+")


class PcapValidationError(ValueError):
    """Raised when an uploaded PCAP fails type, size, or magic-byte checks."""


def sanitize_filename(raw_name: str) -> str:
    """Strip directory components and unsafe characters for display metadata only."""
    base = Path(raw_name or "upload.pcap").name
    cleaned = _SAFE_FILENAME_RE.sub("_", base).strip("._")
    if not cleaned:
        cleaned = "upload.pcap"
    return cleaned[:180]


def validate_pcap_header(header: bytes) -> bool:
    """Return True iff bytes start with a valid libpcap or pcapng magic header."""
    if len(header) < 4:
        return False
    return any(header.startswith(magic) for magic in _PCAP_MAGIC_PREFIXES)


def validate_and_save_pcap(
    filename: str,
    content: bytes,
    upload_dir: Path,
    max_bytes: int,
) -> tuple[str, Path, str, int]:
    """Validate extension, size, and magic bytes, then write under a UUID filename.

    Returns (sanitized_original_name, stored_path, sha256_hex, size_bytes).
    """
    safe_name = sanitize_filename(filename)
    ext = Path(safe_name).suffix.lower()
    if ext not in _ALLOWED_EXTENSIONS:
        raise PcapValidationError(
            f"Unsupported file extension '{ext}'. Allowed: {sorted(_ALLOWED_EXTENSIONS)}"
        )

    size = len(content)
    if size < 24:
        raise PcapValidationError("File is too small to be a valid PCAP/PCAPNG capture")
    if size > max_bytes:
        raise PcapValidationError(
            f"File exceeds maximum allowed size of {max_bytes // (1024 * 1024)} MB"
        )
    if not validate_pcap_header(content[:4]):
        raise PcapValidationError("Invalid PCAP/PCAPNG magic header")

    sha256_hex = hashlib.sha256(content).hexdigest()
    upload_dir.mkdir(parents=True, exist_ok=True)
    # Never derive disk path from user-supplied filename (prevents path traversal).
    stored_path = (upload_dir / f"{uuid.uuid4()}{ext}").resolve()
    if upload_dir.resolve() not in stored_path.parents:
        raise PcapValidationError("Resolved upload path escaped upload directory")
    stored_path.write_bytes(content)
    return safe_name, stored_path, sha256_hex, size
