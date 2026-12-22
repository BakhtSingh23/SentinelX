"""Tests for the evidence slicer and its hashing.

The slicer is the one place where the platform writes a file a reviewer will trust,
so the tests use a real capture from the repository rather than a synthetic buffer.
"""

from __future__ import annotations

import struct
from pathlib import Path

import pytest

from app.services.evidence import (
    EvidenceError,
    sha256_file,
    slice_pcap,
    verify_artifact,
)

SAMPLE = Path(__file__).resolve().parents[2] / "lab" / "pcaps" / "phase1_sample.pcap"


def _packet_count(path: Path) -> int:
    raw = path.read_bytes()
    endian = "<" if struct.unpack("<I", raw[:4])[0] == 0xA1B2C3D4 else ">"
    offset = 24
    count = 0
    while offset + 16 <= len(raw):
        _, _, incl_len, _ = struct.unpack(f"{endian}IIII", raw[offset : offset + 16])
        offset += 16 + incl_len
        count += 1
    return count


@pytest.mark.skipif(not SAMPLE.exists(), reason="sample capture not present")
def test_slice_keeps_only_the_named_pairs(tmp_path: Path) -> None:
    result = slice_pcap(SAMPLE, [("172.28.10.20", "172.28.20.10")], tmp_path / "slice.pcap")
    assert result.packet_count > 0
    assert result.packet_count < _packet_count(SAMPLE), "the slice must be a subset"
    assert result.size_bytes > 24
    assert len(result.sha256) == 64
    assert verify_artifact(result.path, result.sha256)


@pytest.mark.skipif(not SAMPLE.exists(), reason="sample capture not present")
def test_slice_is_deterministic(tmp_path: Path) -> None:
    first = slice_pcap(SAMPLE, [("172.28.10.20", "172.28.20.10")], tmp_path / "a.pcap")
    second = slice_pcap(SAMPLE, [("172.28.10.20", "172.28.20.10")], tmp_path / "b.pcap")
    assert first.sha256 == second.sha256


@pytest.mark.skipif(not SAMPLE.exists(), reason="sample capture not present")
def test_slice_includes_both_directions(tmp_path: Path) -> None:
    forward = slice_pcap(SAMPLE, [("172.28.10.20", "172.28.20.10")], tmp_path / "f.pcap")
    reverse = slice_pcap(SAMPLE, [("172.28.20.10", "172.28.10.20")], tmp_path / "r.pcap")
    assert forward.sha256 == reverse.sha256, "a connection is not evidence with only one half"


@pytest.mark.skipif(not SAMPLE.exists(), reason="sample capture not present")
def test_slice_refuses_when_nothing_matches(tmp_path: Path) -> None:
    with pytest.raises(EvidenceError, match="no packets"):
        slice_pcap(SAMPLE, [("10.9.9.9", "10.9.9.10")], tmp_path / "empty.pcap")


def test_slice_refuses_a_non_pcap(tmp_path: Path) -> None:
    bogus = tmp_path / "bogus.pcap"
    bogus.write_bytes(b"not a pcap at all, just text padding here")
    with pytest.raises(EvidenceError):
        slice_pcap(bogus, [("1.1.1.1", "2.2.2.2")], tmp_path / "out.pcap")


def test_slice_refuses_when_no_pairs_are_given(tmp_path: Path) -> None:
    with pytest.raises(EvidenceError, match="no host pairs"):
        slice_pcap(SAMPLE, [(None, None)], tmp_path / "out.pcap")


def test_hash_changes_when_the_file_changes(tmp_path: Path) -> None:
    path = tmp_path / "artifact.bin"
    path.write_bytes(b"original evidence")
    digest = sha256_file(path)
    assert verify_artifact(path, digest)
    path.write_bytes(b"tampered evidence")
    assert not verify_artifact(path, digest)
