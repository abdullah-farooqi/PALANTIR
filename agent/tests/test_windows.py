"""Windows telemetry, from a fake registry, fake psutil answers and saved command output, so it runs on Linux CI."""
import json
import subprocess
import sys
import threading
import time
from collections import namedtuple
from pathlib import Path
from types import SimpleNamespace

import psutil
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import agent_config  # noqa: E402
import common  # noqa: E402
from routes import actions  # noqa: E402
import canonical  # noqa: E402
import capabilities  # noqa: E402
import platforms  # noqa: E402
from collectors import identity, kernel_stats, network, processes, storage, system, windows_events  # noqa: E402
from collectors import windows as readers  # noqa: E402
from platforms import windows as table  # noqa: E402

CURRENT_VERSION = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"
BIOS = r"HARDWARE\DESCRIPTION\System\BIOS"
CPU0 = r"HARDWARE\DESCRIPTION\System\CentralProcessor\0"
SESSION_MANAGER = r"SYSTEM\CurrentControlSet\Control\Session Manager"
CBS_REBOOT = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending"
UPDATE_REBOOT = r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired"

W32TM = """Leap Indicator: {leap}
Stratum: 3 (secondary reference - syncd by (S)NTP)
Precision: -23 (119.209ns per tick)
Root Delay: 0.1242801s
Root Dispersion: 14.3477164s
ReferenceId: {reference}
Last Successful Sync Time: 12/24/2026 1:47:16 AM
Source: time.windows.com,0x9
Poll Interval: 10 (1024s)
"""
FIREWALL = ('[{"Name":"Domain","Enabled":1,"DefaultInboundAction":4,"DefaultOutboundAction":2},'
            '{"Name":"Public","Enabled":0,"DefaultInboundAction":0,"DefaultOutboundAction":0}]')
ADAPTERS = ('[{"Name":"Wi-Fi 2","HardwareInterface":true,"NdisPhysicalMedium":9},'
            '{"Name":"Ethernet 2","HardwareInterface":true,"NdisPhysicalMedium":14},'
            '{"Name":"vEthernet (WSL)","HardwareInterface":false,"NdisPhysicalMedium":0}]')


class FakeWinreg:
    """Enough of winreg to read: {key path: {value name: value}}. A path in `denied` refuses to open."""

    HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY = object(), 1, 256

    def __init__(self, keys, denied=()):
        self.keys, self.denied = keys, set(denied)

    def OpenKey(self, _root, path, _reserved=0, _access=0):
        if path in self.denied:
            raise PermissionError(path)
        if path not in self.keys:
            raise FileNotFoundError(path)
        values = self.keys[path]
        return type("Key", (), {"__enter__": lambda s: values, "__exit__": lambda s, *a: False})()

    def QueryValueEx(self, key, name):
        if name not in key:
            raise FileNotFoundError(name)
        return key[name], 1


@pytest.fixture
def windows(monkeypatch):
    monkeypatch.setattr(agent_config, "WINDOWS", True)
    for name in ("HOST_PROC", "HOST_SYS", "HOST_ROOT", "HOST_LOG"):
        monkeypatch.setattr(agent_config, name, Path("<not-on-windows>"))
    monkeypatch.setattr(kernel_stats, "_time_sync_cache", None)
    system._CPU_MODEL_CACHE.clear()
    readers.reset()
    identity.reset()
    yield
    system._CPU_MODEL_CACHE.clear()
    readers.reset()
    identity.reset()


def _registry(monkeypatch, keys, denied=()):
    monkeypatch.setitem(sys.modules, "winreg", FakeWinreg(keys, denied))


def _commands(monkeypatch, answers):
    """Fake the external commands: {word found in the command line: (exit code, stdout)}. Records each call."""
    calls = []

    def run(argv, **kwargs):
        calls.append((argv, kwargs))
        assert isinstance(argv, list) and kwargs.get("timeout") and not kwargs.get("shell")
        for word, (code, out) in answers.items():
            if any(word in part for part in argv):
                return subprocess.CompletedProcess(argv, code, out.encode(), b"")
        raise FileNotFoundError(argv[0])

    monkeypatch.setattr(readers.subprocess, "run", run)
    return calls


def _wait_for(read, wanted):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        value = read()
        if wanted(value):
            return value
        time.sleep(0.01)
    raise AssertionError("the background reading never arrived")


@pytest.mark.parametrize("product,build,pretty,major", [
    ("Windows 10 Enterprise", "26100", "Windows 11 Enterprise (build 26100.1742)", "11"),  # the registry still says 10
    ("Windows 10 Pro", "19045", "Windows 10 Pro (build 19045.1742)", "10"),
    ("Windows Server 2022 Standard", "20348", "Windows Server 2022 Standard (build 20348.1742)", "2022"),
])
def test_the_os_is_named_from_the_registry(monkeypatch, windows, product, build, pretty, major):
    _registry(monkeypatch, {CURRENT_VERSION: {"ProductName": product, "CurrentBuildNumber": build, "UBR": 1742,
                                              "DisplayVersion": "24H2", "CurrentMajorVersionNumber": 10,
                                              "CurrentMinorVersionNumber": 0}})
    release = system._read_os_release()
    assert release["ID"] == "windows" and release["PRETTY_NAME"] == pretty and release["VERSION_ID"] == major
    assert release["VERSION"] == "24H2" and release["BUILD_ID"] == f"{build}.1742"
    assert system._kernel() == f"10.0.{build}.1742"


def test_cpu_model_comes_from_the_registry(monkeypatch, windows):
    _registry(monkeypatch, {CPU0: {"ProcessorNameString": "  Fixture CPU   @ 3.00GHz "}})
    assert system._cpu_model() == "Fixture CPU @ 3.00GHz"


@pytest.mark.parametrize("vendor,product,virtual,hypervisor", [
    ("VMware, Inc.", "VMware Virtual Platform", True, "VMware"),
    ("Microsoft Corporation", "Virtual Machine", True, "Hyper-V"),
    ("Dell Inc.", "Latitude 7420", False, None),
])
def test_virtualization_is_read_from_the_bios_labels(monkeypatch, windows, vendor, product, virtual, hypervisor):
    _registry(monkeypatch, {BIOS: {"SystemManufacturer": vendor, "SystemProductName": product}})
    assert system._virtualization() == {"is_virtual": virtual, "hypervisor": hypervisor, "vendor": vendor, "product": product}


def test_virtualization_is_unknown_without_bios_labels(monkeypatch, windows):
    _registry(monkeypatch, {})
    assert system._virtualization()["is_virtual"] is None


@pytest.mark.parametrize("keys,denied,expected", [
    ({SESSION_MANAGER: {}}, (), False),
    ({SESSION_MANAGER: {}, CBS_REBOOT: {}}, (), True),
    ({SESSION_MANAGER: {}, UPDATE_REBOOT: {}}, (), True),
    ({SESSION_MANAGER: {"PendingFileRenameOperations": ["\\??\\C:\\x", ""]}}, (), True),
    ({SESSION_MANAGER: {}}, (CBS_REBOOT,), None),  # cannot tell is not the same as no
    ({SESSION_MANAGER: {}, UPDATE_REBOOT: {}}, (CBS_REBOOT,), True),
])
def test_reboot_required_needs_any_one_sign(monkeypatch, windows, keys, denied, expected):
    _registry(monkeypatch, keys, denied)
    assert system._reboot_required({}) is expected


@pytest.mark.parametrize("leap,reference,synchronized", [
    ("0(no warning)", "0xA9FEA97B (source IP:  169.254.169.123)", True),
    ("3(not synchronized)", "0x00000000 (unspecified)", False),
    ("0(no warning)", '0x4C4F434C (source name:  "LOCL")', False),  # free running on the board's own clock
])
def test_time_sync_is_read_by_position_so_any_language_works(monkeypatch, windows, leap, reference, synchronized):
    calls = _commands(monkeypatch, {"w32tm": (0, W32TM.format(leap=leap, reference=reference))})
    assert kernel_stats.system_stats()["time_sync"] == {
        "status": "available", "synchronized": synchronized, "ntp_enabled": None, "source": "w32tm"}
    kernel_stats.system_stats()
    assert len(calls) == 1  # asked once a minute, not on every refresh


def test_a_stopped_time_service_is_unsupported_not_unsynchronized(monkeypatch, windows):
    _commands(monkeypatch, {"w32tm": (1, "The following error occurred: The service has not been started. (0x80070426)")})
    found = kernel_stats.system_stats()["time_sync"]
    assert found["status"] == "unsupported" and "synchronized" not in found


def test_kernel_readings_windows_lacks_say_so(monkeypatch, windows):
    _commands(monkeypatch, {})
    found = {**kernel_stats.system_stats(), **kernel_stats.network_stats()}
    for name in ("pressure", "file_handles", "entropy", "conntrack"):
        assert found[name]["status"] == "unsupported" and "Windows" in found[name]["reason"], name


def test_the_firewall_is_read_in_the_background_and_never_waited_for(monkeypatch, windows):
    release = threading.Event()

    def run(argv, **kwargs):
        release.wait(5)
        return subprocess.CompletedProcess(argv, 0, FIREWALL.encode(), b"")

    monkeypatch.setattr(readers.subprocess, "run", run)
    assert network._firewall_state()["status"] == "unavailable"  # answered at once, while the command still runs
    release.set()
    state = _wait_for(network._firewall_state, lambda value: value["status"] == "available")
    assert state["ruleset"]["profiles"] == [
        {"name": "Domain", "enabled": True, "default_inbound": "block", "default_outbound": "allow"},
        {"name": "Public", "enabled": False, "default_inbound": "not_configured", "default_outbound": "not_configured"}]


@pytest.mark.parametrize("answer", [(1, ""), (0, "not json"), (0, "[" * 100_000)])
def test_a_firewall_answer_that_cannot_be_read_is_unavailable(monkeypatch, windows, answer):
    _commands(monkeypatch, {"Get-NetFirewallProfile": answer})
    state = _wait_for(network._firewall_state, lambda value: "still being read" not in value.get("reason", ""))
    assert state["status"] == "unavailable"


def _fake_nics(monkeypatch):
    Address = namedtuple("Address", "family address netmask")
    Stats = namedtuple("Stats", "isup speed mtu")
    monkeypatch.setattr(psutil, "net_if_stats", lambda: {
        "Wi-Fi 2": Stats(True, 866, 1500), "Ethernet 2": Stats(False, 0, 1500),
        "vEthernet (WSL)": Stats(True, 10000, 1500), "Loopback Pseudo-Interface 1": Stats(True, 1073, 1500)})
    monkeypatch.setattr(psutil, "net_if_addrs", lambda: {
        "Wi-Fi 2": [Address(psutil.AF_LINK, "AA-BB-CC-00-11-22", None), Address(2, "192.0.2.10", "255.255.255.0"),
                    Address(23, "fe80::1%12", None)]})


def test_interfaces_carry_link_state_addresses_and_what_kind_they_are(monkeypatch, windows):
    _fake_nics(monkeypatch)
    _commands(monkeypatch, {"Get-NetAdapter": (0, ADAPTERS)})
    details = _wait_for(network._interface_details, lambda value: value["Wi-Fi 2"]["kind"] is not None)
    assert details["Wi-Fi 2"] == {
        "state": "up", "speed_mbps": 866, "mtu": 1500, "mac": "aa:bb:cc:00:11:22", "kind": "wireless",
        "addresses": [{"family": "ipv4", "address": "192.0.2.10", "netmask": "255.255.255.0"},
                      {"family": "ipv6", "address": "fe80::1", "netmask": None}]}
    assert details["Ethernet 2"]["kind"] == "ethernet" and details["Ethernet 2"]["state"] == "down"
    assert details["Ethernet 2"]["speed_mbps"] is None  # 0 means the driver does not know
    assert details["vEthernet (WSL)"]["kind"] == "virtual"
    assert details["Loopback Pseudo-Interface 1"]["kind"] == "loopback"


def test_socket_counts_come_from_the_socket_table(monkeypatch, windows):
    import socket
    row = namedtuple("Socket", "family type status")
    monkeypatch.setattr(psutil, "net_connections", lambda kind="inet": [
        row(socket.AF_INET, socket.SOCK_STREAM, "ESTABLISHED"), row(socket.AF_INET, socket.SOCK_STREAM, "TIME_WAIT"),
        row(socket.AF_INET6, socket.SOCK_STREAM, "LISTEN"), row(socket.AF_INET, socket.SOCK_DGRAM, "NONE"),
        row(socket.AF_INET6, socket.SOCK_DGRAM, "NONE")])
    assert kernel_stats.network_stats()["sockets"] == {
        "status": "available", "used": 5, "tcp": {"inuse": 1, "orphan": None, "time_wait": 1, "allocated": None},
        "udp_inuse": 1, "tcp6_inuse": 1, "udp6_inuse": 1}


Partition = namedtuple("Partition", "device mountpoint fstype opts")
Usage = namedtuple("Usage", "total used free percent")


def test_filesystems_come_from_psutil_with_inodes_left_unknown(monkeypatch, windows):
    monkeypatch.setattr(psutil, "disk_partitions", lambda all=False: [
        Partition("C:\\", "C:\\", "NTFS", "rw,fixed"), Partition("D:\\", "D:\\", "", "cdrom"),
        Partition("E:\\", "E:\\", "", "rw,removable")])
    monkeypatch.setattr(psutil, "disk_usage", lambda path: Usage(1000, 250, 750, 25.0))
    reply = table.collect_storage()
    assert reply["status"] == "available" and reply["data"]["unresponsive_mounts"] == []
    assert reply["data"]["filesystems"] == [{
        "device": "C:\\", "mountpoint": "C:\\", "filesystem": "NTFS", "options": "rw,fixed", "total_bytes": 1000,
        "used_bytes": 250, "free_bytes": 750, "percent": 25.0, "inodes_total": None, "inodes_used": None,
        "inodes_percent": None, "status": "available"}]
    normalized = canonical._canonical_data("storage", reply["data"])
    assert normalized["raid"] is None and "Windows" in normalized["raid_status"]["reason"]


def test_a_drive_that_does_not_answer_does_not_freeze_storage(monkeypatch, windows):
    release = threading.Event()

    def usage(path):
        if path == "Z:\\":
            release.wait(10)
        return Usage(1000, 250, 750, 25.0)

    monkeypatch.setattr(psutil, "disk_partitions", lambda all=False: [
        Partition("C:\\", "C:\\", "NTFS", "rw,fixed"), Partition("Z:\\", "Z:\\", "NTFS", "rw,remote")])
    monkeypatch.setattr(psutil, "disk_usage", usage)
    monkeypatch.setattr(agent_config, "STORAGE_STAT_TIMEOUT_SECONDS", 0.2)
    try:
        reply = table.collect_storage()
        assert reply["status"] == "partial" and reply["data"]["unresponsive_mounts"] == ["Z:\\"]
        assert [row["mountpoint"] for row in reply["data"]["filesystems"]] == ["C:\\"]
    finally:
        release.set()
        storage._STAT_PENDING.clear()


class _Service:
    def __init__(self, name, status, display=None, error=None):
        self._name, self._status, self._display, self._error = name, status, display or name, error

    def name(self):
        return self._name

    def status(self):
        if self._error:
            raise self._error
        return self._status

    def display_name(self):
        return self._display

    def start_type(self):
        if self._error:
            raise self._error
        return "automatic" if self._name == "Spooler" else "manual"


def test_services_use_the_same_columns_as_systemd(monkeypatch, windows):
    monkeypatch.setattr(psutil, "win_service_iter", lambda: [
        _Service("Dhcp", "running", "DHCP Client"), _Service("Spooler", "stopped"), _Service("x", "start_pending"),
        _Service("locked", "running", error=psutil.AccessDenied()), _Service("gone", "running", error=FileNotFoundError())],
        raising=False)
    reply = table.collect_services()
    assert reply["status"] == "available" and reply["data"]["manager"] == "windows-scm"
    rows = {row["unit"]: row for row in reply["data"]["services"]}
    assert rows["Dhcp"] == {"unit": "Dhcp", "load": "loaded", "active": "active", "sub": "running", "description": "DHCP Client",
                            "start": "manual"}
    # Stopped but set to start by itself: the master needs both to tell that from a service nobody asked for.
    assert rows["Spooler"]["start"] == "automatic" and rows["locked"]["start"] == "unknown"
    assert rows["Spooler"]["active"] == "inactive" and rows["x"]["active"] == "activating"
    assert rows["locked"]["active"] == "unknown" and rows["gone"]["active"] == "unknown"  # listed, not guessed


def test_cloud_labels_come_from_the_registry_and_the_chassis_tag(monkeypatch, windows):
    _registry(monkeypatch, {BIOS: {"SystemManufacturer": "Microsoft Corporation", "SystemProductName": "Virtual Machine",
                                   "BIOSVendor": "American Megatrends"}})
    _commands(monkeypatch, {"Win32_SystemEnclosure": (0, json.dumps({"SMBIOSAssetTag": identity._AZURE_ASSET_TAG}))})
    assert identity.snapshot()["provider"] is None  # the first answer never waits for PowerShell
    monkeypatch.setattr(agent_config, "CLOUD_METADATA_ENABLED", False)
    identity.refresh()
    assert identity.snapshot()["provider"] == "azure"


def test_the_system_category_has_windows_values_and_no_invented_zeros(monkeypatch, windows):
    _registry(monkeypatch, {CPU0: {"ProcessorNameString": "Fixture CPU"}})
    _commands(monkeypatch, {})
    monkeypatch.setattr(system.psutil, "boot_time", lambda: time.time() - 3600)
    monkeypatch.setattr(system.psutil, "sensors_battery",
                        lambda: SimpleNamespace(percent=81.4, power_plugged=False, secsleft=100), raising=False)
    monkeypatch.setattr(system._CPU_SAMPLER, "current", lambda: {
        "cpu_pct": 5.0, "cores": [5.0], "window_samples": 1,
        "times": {"user": 3.0, "nice": 0.0, "system": 2.0, "idle": 95.0, "iowait": 0.0, "irq": 0.0, "softirq": 0.0, "steal": 0.0}})
    data = system.collect_system()["data"]
    assert data["cpu_times"] == {"user": 3.0, "system": 2.0, "idle": 95.0}
    assert data["cpu_model"] == "Fixture CPU" and 3590 < data["uptime_seconds"] < 3700
    assert data["load_average"] == [] and data["temperatures"] == [] and data["vmstat"] == {}
    assert data["batteries"] == [{"name": "battery", "percent": 81, "status": "Discharging"}]


def test_windows_has_its_own_table_with_every_category(windows):
    chosen = platforms.select("windows")
    assert chosen.name == "windows" and chosen.source == "windows-host-collector"
    assert chosen.collectors.keys() == platforms.select("linux").collectors.keys()


@pytest.mark.parametrize("name", ["containers", "vms"])
def test_what_is_not_collected_on_windows_says_so(windows, name):
    reply = platforms.select("windows").collectors[name]()
    assert reply["status"] == "unsupported" and "Windows" in reply["data"]["reason"]
    assert reply["data"]["containers" if name == "containers" else "vms"] == []


def test_windows_capabilities_are_not_linux_ones(monkeypatch, windows):
    monkeypatch.setattr(psutil, "win_service_iter", lambda: [], raising=False)
    _commands(monkeypatch, {})
    monkeypatch.setattr(windows_events, "capability", lambda: {"status": "available", "sources": ["System"], "reason": None})
    capabilities.clear_cache()
    try:
        found = capabilities.discover_capabilities()
    finally:
        capabilities.clear_cache()
    assert found["services"]["status"] == "available" and found["services"]["source"] == "windows-scm"
    for name in ("containers", "vms", "temperatures", "load_average", "pressure", "raid"):
        assert found[name]["status"] == "unsupported" and found[name]["reason"], name
    assert "linux" not in json.dumps(found).lower()


@pytest.mark.skipif(sys.platform != "win32", reason="runs the real readers, so it needs Windows")
def test_every_category_answers_on_a_real_windows_host(monkeypatch):
    monkeypatch.setattr(agent_config, "WINDOWS", True)
    for name in ("HOST_PROC", "HOST_SYS", "HOST_ROOT", "HOST_LOG"):
        monkeypatch.setattr(agent_config, name, Path("<not-on-windows>"))
    for name, collect in platforms.select("windows").collectors.items():
        reply = collect()
        assert reply["status"] in {"available", "partial", "unsupported"}, (name, reply)
        json.dumps(reply)


# --- what the first real master showed --------------------------------------------------------------------------------

def test_memory_that_windows_cannot_tell_apart_from_available_is_left_out(monkeypatch, windows):
    _commands(monkeypatch, {})
    memory = system.collect_system()["data"]["memory"]
    assert memory["free_bytes"] is None and memory["available_bytes"] > 0


def test_the_idle_process_is_not_a_process(monkeypatch, windows):
    Fake = namedtuple("Fake", "info")
    found = [Fake({"pid": 0, "name": "System Idle Process"}), Fake({"pid": 8, "name": "work.exe"})]
    monkeypatch.setattr(psutil, "process_iter", lambda attrs=None: iter(found))
    monkeypatch.setattr(processes, "_ppid_map", lambda: {})
    data = processes.collect_processes()["data"]
    assert data["process_count"] == 1
    assert [row["name"] for row in data["rows"]] == ["work.exe"] == [row["name"] for row in data["top_by_rss"]]


DISKS = json.dumps([
    {"DeviceId": "0", "FriendlyName": "KXG NVMe 512GB", "Size": 512110190592, "MediaType": "SSD", "BusType": "NVMe"},
    {"DeviceId": "1", "FriendlyName": "Old  disk", "Size": 1000204886016, "MediaType": 3, "BusType": 7},
    {"DeviceId": "x", "FriendlyName": "no number", "Size": -1, "MediaType": None, "BusType": None}])


def test_physical_disks_are_the_block_devices(monkeypatch, windows):
    _commands(monkeypatch, {"Get-PhysicalDisk": (0, DISKS)})
    devices = _wait_for(readers.block_devices, bool)
    assert devices == [
        {"name": "PhysicalDrive0", "size_bytes": 512110190592, "rotational": False, "removable": False,
         "model": "KXG NVMe 512GB", "kind": "nvme"},
        {"name": "PhysicalDrive1", "size_bytes": 1000204886016, "rotational": True, "removable": True,
         "model": "Old disk", "kind": "disk"}]


def test_protocol_counters_use_the_names_linux_uses_and_add_both_address_families(monkeypatch, windows):
    monkeypatch.setattr(readers, "_statistics", lambda function, family: list(range(30)) if function != "GetUdpStatisticsEx" else [5, 1, 2, 7, 3])
    counters = readers.protocol_counters()
    assert counters["Tcp"]["ActiveOpens"] == 8 and counters["Tcp"]["RetransSegs"] == 22 and counters["Tcp"]["CurrEstab"] == 16
    assert counters["Udp"] == {"InDatagrams": 10, "NoPorts": 2, "InErrors": 4, "OutDatagrams": 14}
    assert counters["Ip"]["InReceives"] == 4 and counters["Ip"]["OutRequests"] == 18


def test_a_protocol_table_that_cannot_be_read_is_left_out(monkeypatch, windows):
    monkeypatch.setattr(readers, "_statistics", lambda function, family: None)
    assert readers.protocol_counters() == {}


@pytest.mark.parametrize("name", ["MemCompression", "Memory Compression", "Registry", "lsass.exe", "CSRSS.EXE"])
def test_the_names_psutil_gives_for_critical_processes_are_refused(monkeypatch, windows, name):
    monkeypatch.setattr(actions, "_own_ancestors", lambda: set())
    monkeypatch.setattr(psutil, "Process", lambda pid: namedtuple("Fake", "name")(lambda: name))
    assert actions._protected_process_reason(4321)


def test_the_process_list_says_which_processes_are_protected(monkeypatch, windows):
    Fake = namedtuple("Fake", "info")
    found = [Fake({"pid": 4, "name": "System"}), Fake({"pid": 900007, "name": "MemCompression"}),
             Fake({"pid": 900008, "name": "work.exe"}), Fake({"pid": 900009, "name": None})]
    monkeypatch.setattr(psutil, "process_iter", lambda attrs=None: iter(found))
    monkeypatch.setattr(processes, "_ppid_map", lambda: {})
    rows = processes.collect_processes()["data"]["rows"]
    assert {row["pid"]: row["protected"] for row in rows} == {4: True, 900007: True, 900008: False, 900009: True}


def test_a_linux_process_row_has_no_protected_field(monkeypatch):
    Fake = namedtuple("Fake", "info")
    monkeypatch.setattr(psutil, "process_iter", lambda attrs=None: iter([Fake({"pid": 8, "name": "work"})]))
    assert "protected" not in processes.collect_processes()["data"]["rows"][0]


# --- what the audit found ---------------------------------------------------------------------------------------------

def test_disk_times_are_in_milliseconds(monkeypatch, windows):
    Counters = namedtuple("Counters", "read_bytes write_bytes read_count write_count read_time write_time")
    monkeypatch.setattr(psutil, "disk_io_counters", lambda **kwargs: {"PhysicalDrive0": Counters(1, 2, 3, 4, 1.5, 0.25)})
    (row,) = system._disk_io()  # psutil gives seconds on Windows, whatever its names say
    assert row["read_time_ms"] == 1500 and row["write_time_ms"] == 250


@pytest.mark.parametrize("text", [
    "net.exe -Password Zz9tail", 'tool --password "Zz9 tail"', "cli --token Zz9tail", "schtasks /create /rp Zz9tail /tn x",
    "Server=a;Pwd=Zz9tail;x=1", "<Password>Zz9tail</Password>", "curl -u bob:Zz9tail http://x",
    "Authorization: Basic Zz9tail", 'PASSWORD="Zz9 tail"', '{"password": "Zz9 tail"}', r"net use \\s\share Zz9tail /user:bob",
    r"net use \\s\share /user:bob Zz9tail", "net user bob Zz9tail /add"])
def test_secrets_in_the_forms_windows_tools_write_are_hidden(text):
    hidden = common._redact_text(text)
    assert "Zz9" not in hidden and "tail" not in hidden and "[REDACTED]" in hidden


@pytest.mark.parametrize("text", [
    "net user /domain", "ssh -p 22 host", "docker run -u 1000:1000 image", "The password was changed for the account.",
    r"tool --password-file C:\keys\x.txt", "the token bucket filled", r"net use \\s\share /user:bob", "net user bob /active:no"])
def test_ordinary_command_lines_are_left_alone(text):
    assert common._redact_text(text) == text


def test_a_quoted_password_with_spaces_is_hidden_in_a_command_line(monkeypatch, windows):
    Fake = namedtuple("Fake", "info")
    found = [Fake({"pid": 900008, "name": "tool.exe", "cmdline": ["tool.exe", "--password", "Zz9 tail"]})]
    monkeypatch.setattr(psutil, "process_iter", lambda attrs=None: iter(found))
    monkeypatch.setattr(processes, "_ppid_map", lambda: {})
    assert "tail" not in processes.collect_processes()["data"]["rows"][0]["command"]


def test_the_firewall_is_read_as_it_is_in_force(monkeypatch, windows):
    calls = _commands(monkeypatch, {"Get-NetFirewallProfile": (0, FIREWALL)})
    _wait_for(network._firewall_state, lambda value: value["status"] == "available")
    assert any("-PolicyStore ActiveStore" in " ".join(argv) for argv, _ in calls)


def test_a_reused_process_number_is_not_shown_under_the_old_name(monkeypatch, windows):
    cleared = []

    def iterate(attrs=None):
        return iter([])
    iterate.cache_clear = lambda: cleared.append(True)  # psutil keeps a process's name for as long as its number lives
    monkeypatch.setattr(psutil, "process_iter", iterate)
    processes.collect_processes()
    assert cleared


def test_a_parent_younger_than_its_child_is_not_its_parent(monkeypatch, windows):
    Fake = namedtuple("Fake", "info")
    found = [Fake({"pid": 900001, "name": "new.exe", "create_time": 200.0}), Fake({"pid": 900002, "name": "old.exe", "create_time": 100.0})]
    monkeypatch.setattr(psutil, "process_iter", lambda attrs=None: iter(found))
    monkeypatch.setattr(processes, "_ppid_map", lambda: {900002: 900001})
    rows = {row["pid"]: row["ppid"] for row in processes.collect_processes()["data"]["rows"]}
    assert rows[900002] is None


def test_a_cut_list_of_services_says_so(monkeypatch, windows):
    monkeypatch.setattr(psutil, "win_service_iter", lambda: [_Service("a", "running"), _Service("b", "running")], raising=False)
    assert table.collect_services()["data"]["truncated"] is False
    monkeypatch.setattr(readers, "_MAX_SERVICES", 1)
    assert table.collect_services()["data"]["truncated"] is True


def test_a_failed_refresh_keeps_the_disks_last_seen(monkeypatch, windows):
    _commands(monkeypatch, {"Get-PhysicalDisk": (0, DISKS)})
    _wait_for(readers.block_devices, bool)
    readers._DISKS._at -= 10_000
    _commands(monkeypatch, {"Get-PhysicalDisk": (1, "")})
    readers.block_devices()
    readers._DISKS._thread.join(5)
    assert len(readers.block_devices()) == 2


def test_text_written_to_make_redaction_slow_does_not():
    started = time.perf_counter()
    common._redact_text("net use " * 2000)  # an event message is up to 16k, and anyone can write one
    assert time.perf_counter() - started < 0.2


# The same redaction runs on Linux hosts: it must not eat their ordinary lines, nor hide less than it did.
@pytest.mark.parametrize("text", [
    "sudo:  bob : TTY=pts/0 ; PWD=/home/bob ; USER=root ; COMMAND=/usr/bin/apt update", "OLDPWD=/var/log",
    "date -u +%Y-%m-%dT%H:%M:%SZ", "rsync -u user@host:/srv/data /backup", "docker run --user www-data:www-data nginx",
    "COMMAND=/usr/bin/passwd alice", "journalctl -u nginx --since 10:00", '"GET /token HTTP/1.1" 200'])
def test_ordinary_linux_lines_are_left_alone(text):
    assert common._redact_text(text) == text


@pytest.mark.parametrize("text", [
    "password=Zz9<tail", "password=[Zz9tail]", "password='Zz9tail", 'token="Zz9tail', "DB_PASSWORD=Zz9[tail",
    "DB_PWD=Zz9tail", "curl --user bob:Zz9tail https://x"])
def test_secrets_stay_hidden_however_they_are_punctuated(text):
    hidden = common._redact_text(text)
    assert "Zz9" not in hidden and "tail" not in hidden
