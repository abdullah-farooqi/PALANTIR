"""Which filesystem the Disk figure and the root-disk alert are about."""
from core.filesystems import root_filesystem


def _fs(mountpoint, percent=1.0):
    return {"mountpoint": mountpoint, "percent": percent}


def test_a_linux_host_is_measured_on_its_root():
    assert root_filesystem([_fs("/boot", 99), _fs("/", 46.3)])["percent"] == 46.3


def test_a_windows_host_is_measured_on_drive_c():
    assert root_filesystem([_fs("D:\\", 99), _fs("C:\\", 61.0)])["percent"] == 61.0


def test_neither_means_no_figure_rather_than_another_disk():
    assert root_filesystem([_fs("/boot"), _fs("D:\\")]) is None
    assert root_filesystem([]) is None


def test_a_row_that_is_not_a_filesystem_is_passed_over():
    assert root_filesystem(["C:\\", None, _fs("C:\\", 7.0)])["percent"] == 7.0
