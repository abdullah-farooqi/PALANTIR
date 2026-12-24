import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import agent_config  # noqa: E402
from collectors import storage  # noqa: E402

GIB = 2**30
HEALTHY = {"device": "/dev/sda1", "mountpoint": "/", "filesystem": "ext4", "options": "rw"}
HUNG_NFS = {"device": "filer:/export", "mountpoint": "/mnt/filer", "filesystem": "nfs4", "options": "rw"}


def _statvfs_result(files=1000, files_free=400):
    return SimpleNamespace(f_frsize=4096, f_blocks=GIB // 4096 * 10, f_bfree=GIB // 4096 * 4,
                           f_bavail=GIB // 4096 * 3, f_files=files, f_ffree=files_free, f_favail=files_free)


@pytest.fixture
def two_mounts(monkeypatch):
    monkeypatch.setattr(storage, "_host_mounts", lambda: [HEALTHY, HUNG_NFS])
    monkeypatch.setattr(agent_config, "STORAGE_STAT_TIMEOUT_SECONDS", 0.3)
    monkeypatch.setattr(storage, "_STAT_PENDING", {})
    release = threading.Event()
    calls = []

    def fake_statvfs(path):
        calls.append(str(path))
        if str(path).endswith("/mnt/filer"):
            release.wait(10)  # a dead NFS server: the call does not come back
        return _statvfs_result()

    monkeypatch.setattr(storage, "_statvfs", fake_statvfs)
    yield calls
    release.set()


@pytest.mark.linux_only
def test_a_hung_mount_does_not_freeze_the_storage_category(two_mounts):
    started = time.monotonic()
    result = storage.collect_storage()
    elapsed = time.monotonic() - started

    assert elapsed < 2
    assert [fs["mountpoint"] for fs in result["data"]["filesystems"]] == ["/"]
    assert result["data"]["unresponsive_mounts"] == ["/mnt/filer"]
    assert result["status"] == "partial"


@pytest.mark.linux_only
def test_a_hung_mount_is_not_asked_again_while_the_first_call_still_waits(two_mounts):
    storage.collect_storage()
    storage.collect_storage()
    storage.collect_storage()

    assert sum(1 for path in two_mounts if path.endswith("/mnt/filer")) == 1


def test_a_mount_that_comes_back_is_reported_again(two_mounts, monkeypatch):
    storage.collect_storage()
    monkeypatch.setattr(storage, "_statvfs", lambda path: _statvfs_result())
    storage._STAT_PENDING.clear()  # the hung call finished; the next cycle may ask again

    result = storage.collect_storage()

    assert {fs["mountpoint"] for fs in result["data"]["filesystems"]} == {"/", "/mnt/filer"}
    assert result["data"]["unresponsive_mounts"] == []
    assert result["status"] == "available"


def test_inode_usage_is_reported_next_to_byte_usage(monkeypatch):
    monkeypatch.setattr(storage, "_host_mounts", lambda: [HEALTHY])
    monkeypatch.setattr(storage, "_statvfs", lambda path: _statvfs_result(files=1000, files_free=400))

    root = storage.collect_storage()["data"]["filesystems"][0]

    assert root["inodes_total"] == 1000
    assert root["inodes_used"] == 600
    assert root["inodes_percent"] == 60.0
    assert root["total_bytes"] == 10 * GIB and root["percent"] == pytest.approx(6 / 9 * 100, abs=0.1)  # df basis: used 6 GiB, usable free 3 GiB


def test_a_filesystem_without_inodes_reports_none_instead_of_dividing_by_zero(monkeypatch):
    monkeypatch.setattr(storage, "_host_mounts", lambda: [HEALTHY])
    monkeypatch.setattr(storage, "_statvfs", lambda path: _statvfs_result(files=0, files_free=0))

    root = storage.collect_storage()["data"]["filesystems"][0]

    assert root["inodes_total"] == 0
    assert root["inodes_percent"] is None
