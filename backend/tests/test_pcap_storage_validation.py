import gzip
import sys
import tempfile
import types
import threading
from pathlib import Path

import pytest
import zstandard

from core.config import settings
from core.storage import LocalFilesystemBackend, MinIOBackend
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


class _FakeMinio:
    def __init__(self, names):
        self.names = names
        self.removed = []

    def list_objects(self, bucket, prefix, recursive):
        return [type("O", (), {"object_name": n})() for n in self.names if n.startswith(prefix)]

    def remove_objects(self, bucket, delete_list):
        self.removed = [d._name for d in delete_list]
        return []


def test_minio_purge_is_scoped_to_exact_prefix(monkeypatch):
    stub = types.ModuleType("minio.deleteobjects")
    stub.DeleteObject = type("DeleteObject", (), {"__init__": lambda self, n: setattr(self, "_name", n)})
    monkeypatch.setitem(sys.modules, "minio", types.ModuleType("minio"))
    monkeypatch.setitem(sys.modules, "minio.deleteobjects", stub)
    backend = MinIOBackend("x", "a", "b")
    backend._client = _FakeMinio(["analysis-1/artifacts/a", "analysis-10/artifacts/b"])
    assert backend.purge_prefix("analysis-1") == 1
    assert backend._client.removed == ["analysis-1/artifacts/a"]
    assert backend.purge_prefix("") == 0
    assert backend.purge_prefix("/") == 0
