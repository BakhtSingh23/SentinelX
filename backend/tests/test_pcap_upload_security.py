"""Security tests for safe PCAP upload validation."""

from __future__ import annotations

from pathlib import Path

import pytest

from app.services.pcap_validation import (
    PcapValidationError,
    sanitize_filename,
    validate_and_save_pcap,
    validate_pcap_header,
)


def test_sanitize_filename_blocks_traversal() -> None:
    assert sanitize_filename("../../etc/passwd.pcap") == "passwd.pcap"
    assert ".." not in sanitize_filename("..\\..\\evil.pcap")
    assert sanitize_filename("weird name;$().pcap").endswith(".pcap")


def test_validate_pcap_header() -> None:
    assert validate_pcap_header(b"\xd4\xc3\xb2\xa1" + b"\x00" * 20)
    assert validate_pcap_header(b"\x0a\x0d\x0d\x0a" + b"\x00" * 20)
    assert not validate_pcap_header(b"MZ\x90\x00" + b"\x00" * 20)
    assert not validate_pcap_header(b"ab")


def test_validate_and_save_pcap_roundtrip(tmp_path: Path) -> None:
    fake_pcap = b"\xd4\xc3\xb2\xa1\x02\x00\x04\x00" + b"\x00" * 32
    orig, stored, sha, size = validate_and_save_pcap(
        filename="../../my capture.pcap",
        content=fake_pcap,
        upload_dir=tmp_path,
        max_bytes=1024,
    )
    assert orig == "my_capture.pcap"
    assert stored.parent == tmp_path.resolve()
    assert stored.name != orig  # randomized UUID filename
    assert size == len(fake_pcap)
    assert len(sha) == 64
    assert stored.read_bytes() == fake_pcap


def test_reject_bad_extension_magic_and_size(tmp_path: Path) -> None:
    valid_bytes = b"\xd4\xc3\xb2\xa1" + b"\x00" * 40
    with pytest.raises(PcapValidationError):
        validate_and_save_pcap("malware.exe", valid_bytes, tmp_path, 1024)
    with pytest.raises(PcapValidationError):
        validate_and_save_pcap("fake.pcap", b"not a pcap file at all!!!!", tmp_path, 1024)
    with pytest.raises(PcapValidationError):
        validate_and_save_pcap("huge.pcap", valid_bytes, tmp_path, 32)
