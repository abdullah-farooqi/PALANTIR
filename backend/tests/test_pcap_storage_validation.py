import gzip
import tempfile
import threading
from pathlib import Path

import pytest
import zstandard

from core.config import settings
from core.storage import LocalFilesystemBackend
from workers.pcap.capture import open_decompressed_pcap


def _tmp_leftovers():
    return set(Path(tempfile.gettempdir()).glob("palantir_pcap_*"))


@pytest.mark.parametrize("codec", ["gz", "zst"])
def test_decompression_bomb_is_capped_and_temp_removed(tmp_path, monkeypatch, codec):
    monkeypatch.setattr(settings, "PCAP_MAX_UPLOAD_MB", 1)
    bomb = tmp_path / f"bomb.pcap.{codec}"
    blob = b"\0" * (20 * 1024 * 1024)
    bomb.write_bytes(gzip.compress(blob) if codec == "gz" else zstandard.ZstdCompressor().compress(blob))
    before = _tmp_leftovers()
    with pytest.raises(ValueError, match="decompress"):
        with open_decompressed_pcap(bomb):
            pass
    assert _tmp_leftovers() == before


def test_zstd_multi_frame_is_fully_decompressed(tmp_path):
    path = tmp_path / "multi.pcap.zst"
    c = zstandard.ZstdCompressor()
    path.write_bytes(c.compress(b"abc") + c.compress(b"def"))
    with open_decompressed_pcap(path) as out:
        assert out.read_bytes() == b"abcdef"


def test_corrupt_zstd_raises_and_cleans_up(tmp_path):
    path = tmp_path / "bad.pcap.zst"
    path.write_bytes(b"not zstd at all")
    before = _tmp_leftovers()
    with pytest.raises(Exception):
        with open_decompressed_pcap(path):
            pass
    assert _tmp_leftovers() == before


def test_local_purge_refuses_to_delete_storage_root(tmp_path):
    backend = LocalFilesystemBackend(root=tmp_path)
    key, _ = backend.save_artifact("run-1", b"x")
    for prefix in (".", "run-1/..", "/"):
        backend.purge_prefix(prefix)
    assert backend.read_artifact(key) == b"x"


def test_local_concurrent_identical_saves(tmp_path):
    backend = LocalFilesystemBackend(root=tmp_path)
    errors = []

    def save():
        try:
            for _ in range(50):
                backend.save_artifact("run-1", b"same" * 100000)
        except Exception as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=save) for _ in range(6)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert errors == []
