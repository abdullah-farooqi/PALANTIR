"""One process that plays every collector in the fleet. Host kind and number come from the URL: /h/<kind>/<n>/...

kind: fast (answers at once), slow (every answer takes SLOW_DELAY), hot / hotslow (fast / slow, with CPU over the
alert line on its 1st, 3rd, 5th... poll and under it in between, and a packet snapshot that takes SNAPSHOT_DELAY),
dead (never answers). Row counts follow one real snapshot of this repo's collector (see SIZES_KB); values are made up.

GET /stats returns what only the collector side can see: overlapping polls, gaps between polls, snapshot requests.
Self-check: python fake_collector.py
"""
import asyncio
import json
import os
import time
import uuid
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs

SLOW_DELAY = float(os.getenv("SLOW_DELAY", "1.5"))  # about 11 requests a poll, so a slow host takes ~16 s of the 20 s limit
SNAPSHOT_DELAY = float(os.getenv("SNAPSHOT_DELAY", "40"))  # the real collector merges and hashes history first
FAST_DELAY = 0.02
# JSON size of each /v1/snapshot answer measured from the collector at 222293a on a developer machine.
SIZES_KB = {"system": 4.0, "storage": 13.1, "network": 50.7, "services": 63.5, "processes": 137.4,
            "connections": 16.7, "containers": 35.0, "virtual_machines": 2.2}


def iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def data(category: str, cpu: float) -> dict:
    gib = 1024 ** 3
    if category == "system":
        os_release = {key: "Ubuntu 24.04.1 LTS (Noble Numbat)" for key in ("PRETTY_NAME", "NAME", "VERSION", "ID", "HOME_URL", "BUG_REPORT_URL")}
        load = [1.2, 1.1, 0.9]
        return {
            "cpu_pct": cpu, "cpu_logical_count": 16, "cpu_count": 16, "cpu_model": "13th Gen Intel(R) Core(TM) i7-13700H",
            "cpu_cores_pct": [cpu] * 16, "cpu_times": {"user": cpu * 0.7, "system": cpu * 0.3, "idle": 100 - cpu, "iowait": 0.4},
            "cpu_history": [cpu] * 60, "cpu_history_interval_seconds": 1.0,
            "memory": {"total_bytes": 32 * gib, "available_bytes": 19 * gib, "used_bytes": 13 * gib, "free_bytes": 4 * gib,
                       "buffers_bytes": gib // 2, "cached_bytes": 9 * gib, "percent": 40.6},
            "swap": {"total_bytes": 4 * gib, "used_bytes": gib // 4, "percent": 6.2}, "load_average": load,
            "hostname": "loadtest-host", "kernel": "7.0.0-42-generic", "architecture": "x86_64", "uptime_seconds": 86400.5,
            "virtualization": {"is_virtual": False, "vendor": "Dell Inc.", "product": "PowerEdge R650"},
            "temperatures": [{"sensor": "coretemp", "label": f"Core {i}", "celsius": 48.5} for i in range(23)],
            "os_release": os_release, "system_info": {"hostname": "loadtest-host", "os_release": os_release},
            "cpu": {"model": "i7-13700H", "logical_cores": 16, "utilization_percent": cpu, "load_average": load},
        }
    if category == "storage":
        filesystems = [{"device": f"/dev/nvme0n1p{i}", "mountpoint": mount, "filesystem": "ext4", "options": "rw,relatime",
                        "total_bytes": 512 * gib, "used_bytes": 230 * gib, "free_bytes": 282 * gib, "percent": 45.0,
                        "used_percent": 45.0, "status": "available"} for i, mount in enumerate(("/", "/var"), 1)]
        disks = [{"device": f"nvme{i}n1", "read_bytes": 918_273_645_120, "write_bytes": 564_738_291_200, "read_count": 48_151_623,
                  "write_count": 42_108_151, "read_time_ms": 918273, "write_time_ms": 564738} for i in range(42)]
        return {"filesystems": filesystems, "disk_io": disks, "disks": disks,
                "block_devices": [{"name": "nvme0n1", "size_bytes": 512 * gib, "rotational": False, "kind": "disk"}]}
    if category == "network":
        counters = {key: 918273 for key in ("bytes_recv", "packets_recv", "errors_in", "drops_in", "bytes_sent",
                                              "packets_sent", "errors_out", "drops_out")}
        rows = [{"name": f"ens{i}" if i < 2 else f"veth{i:07x}", "is_loopback": False, **counters, "state": "up", "mtu": 1500,
                 "mac": "02:42:ac:11:00:02", "kind": "ethernet" if i < 2 else "virtual", "rx_bytes_per_sec": 12000.0,
                 "tx_bytes_per_sec": 8000.0, "rx_packets_per_sec": 90.0,
                 "addresses": [{"family": "inet", "address": "172.18.0.2", "prefix": 16}]} for i in range(39)]
        protocols = {name: {f"{name}Counter{i:02d}": 918273 for i in range(18)} for name in ("Ip", "Icmp", "Tcp", "Udp", "UdpLite")}
        return {"interfaces": rows, "interface_rows": rows, "interface_counters": {row["name"]: row for row in rows},
                "protocol_counters": protocols, "firewall": {"status": "available", "reason": "nftables"}}
    if category == "services":
        units = [{"unit": f"example-service-{i}.service", "description": f"Example service number {i} for the host",
                  "load": "loaded", "active": "active", "sub": "running"} for i in range(224)]
        return {"manager": "systemd", "services": units, "units": units, "summary": {"total": 224, "active": 224, "failed": 0}}
    if category == "processes":
        rows = [{"pid": 1000 + i, "ppid": 1, "name": f"worker-{i}", "status": "sleeping", "elevated": False,
                 "rss_bytes": 52_428_800 + i, "threads": 8, "username": "www-data", "user": "www-data",
                 "started_at": 1765900000.5, "start_time": 1765900000.5, "cpu_time_seconds": 120.5, "cpu_pct": 0.4,
                 "cpu_core_pct": 6.4, "command": f"/usr/bin/worker-{i} --config /etc/example/worker.yaml " + "--flag=value " * 18}
                for i in range(130)]
        return {"process_count": 420, "total": 420, "top_by_rss": rows, "rows": rows[:100], "truncated": True}
    if category == "connections":
        sockets = [{"pid": 1000 + i, "process": "nginx", "owner_pid": 1000 + i, "owner_name": "nginx", "family": "ipv4",
                    "type": "tcp", "local_address": "10.20.30.40", "local_port": 443, "remote_address": "10.99.12.200",
                    "remote_port": 50000 + i, "state": "ESTABLISHED"} for i in range(68)]
        return {"count": 68, "total": 68, "truncated": False, "sockets": sockets,
                "states": {"ESTABLISHED": 60, "LISTEN": 8, "SYN_RECV": 0}}
    if category == "containers":
        containers = [{"runtime": "docker", "id": "f" * 64, "name": f"app-{i}", "image": "registry.example.com/team/app:1.2.3",
                       "state": "running", "status": "Up 3 days", "created": 1765900000, "command": "/entrypoint.sh serve " * 4,
                       "ports": [{"ip": "0.0.0.0", "private_port": 8080, "public_port": 8080, "type": "tcp"}], "networks": ["app_default"],
                       "labels": {f"com.docker.compose.label{n}": "/srv/apps/example/docker-compose.yml" for n in range(7)}, "metrics": {"cpu_percent": 1.5, "memory_usage_bytes": 104857600, "memory_limit_bytes": gib,
                                                 "memory_percent": 9.7, "net_rx_bytes": 918273, "net_tx_bytes": 918273,
                                                 "block_read_bytes": 918273, "block_write_bytes": 918273, "pids": 12}}
                      for i in range(30)]
        return {"containers": containers, "sources": {"docker": {"status": "available", "count": 30}},
                "summary": {"total": 30, "running": 30}}
    vms = [{"runtime": "libvirt", "name": f"vm-{i}", "uuid": str(uuid.UUID(int=i)), "state": "running", "cpu_count": 4,
            "max_memory": 8388608, "used_memory": None} for i in range(5)]
    return {"vms": vms, "virtual_machines": vms, "sources": {"libvirt": {"status": "available", "count": 5}, "proxmox": {
        "status": "unsupported", "count": 0, "reason": "Proxmox is not installed on this host."}, "virtualbox": {
        "status": "available", "count": 0}}, "summary": {"total": 5, "running": 5}}


BLOBS = {(category, hot): json.dumps(data(category, 99.0 if hot else 12.0)) for category in SIZES_KB for hot in (False, True)}
CAPABILITIES = [{"name": name, "status": "available", "reason": None, "source": "linux-host-collector", "details": {"status": "available"}}
                for name in ("system", "storage", "network", "services", "processes", "connections", "containers",
                             "virtual_machines", "logs", "packet_capture")]


def envelope(category: str, hot: bool, now: float) -> str:
    head = json.dumps({"schema_version": "1.0", "category": category, "collector_version": "loadtest", "collected_at": iso(now),
                       "served_at": iso(now), "status": {"state": "available", "reason": None}})
    return head[:-1] + ',"data":' + BLOBS[category, hot] + "}"


class Host:
    def __init__(self):
        self.starts: list[float] = []  # when each poll began (its "system" request)
        self.in_flight = 0
        self.last_done = 0.0
        self.overlaps = 0
        self.finished = 0  # polls that got as far as the last category, vms
        self.snapshots = 0


HOSTS: dict[tuple[str, str], Host] = {}


def answer(host: Host, kind: str, path: str, query: dict, now: float) -> str:
    hot = kind.startswith("hot") and len(host.starts) % 2 == 1  # by poll, so a slow poller cannot miss it
    if path.startswith("/v1/snapshot/"):
        return envelope(path.rsplit("/", 1)[1], hot, now)
    if path == "/api/v1/samples/cpu":
        since, limit = float(query.get("since", 0)), int(query.get("limit", 900))
        first = max(int(since) + 1, int(now) - limit + 1)
        cpu = 99.0 if hot else 12.0
        samples = [{"t": float(t), "cpu_pct": cpu, "times": {"user": cpu * 0.7, "system": cpu * 0.3, "iowait": 0.4, "steal": 0.0}}
                   for t in range(first, int(now) + 1)]
        return json.dumps({"schema_version": 1, "status": "available", "now": now, "interval_seconds": 1.0, "samples": samples})
    if path == "/v1/logs":
        since = float(str(query.get("since_cursor", "0")).split("|")[0])
        first = max(int(since) // 3 + 1, int(now) // 3 - 99)  # one line every 3 s, at most 100 an answer
        events = [{"event_id": f"{t}", "timestamp": iso(t * 3), "source": "journald", "severity": "info", "service": "nginx.service",
                   "pid": 812, "message": "Accepted connection from 10.99.12.200 and served the request in 12 ms " * 2,
                   "fields": {"_SYSTEMD_UNIT": "nginx.service", "PRIORITY": "6"}, "parser": "journal"}
                  for t in range(first, int(now) // 3 + 1)]
        return json.dumps({"schema_version": "1.0", "collected_at": iso(now), "status": {"state": "available"},
                           "data": {"events": events, "has_more": False, "dropped": 0}})
    if path == "/v1/capabilities":
        return json.dumps({"schema_version": "1.0", "collector_version": "loadtest", "collected_at": iso(now), "capabilities": CAPABILITIES})
    if path == "/v1/pcap/snapshot":
        created = datetime.now(timezone.utc)
        return json.dumps({"schema_version": "1.0", "collector_version": "loadtest", "snapshot_id": uuid.uuid4().hex,
                           "created_at": created.isoformat(), "expires_at": (created + timedelta(hours=1)).isoformat(),
                           "coverage_seconds": 900, "trigger_type": query.get("trigger_type", "alert"), "files": []})
    return json.dumps({"released": True}) if path.endswith("/release") else ""


def stats() -> dict:
    now = time.time()
    return {f"{kind}-{number}": {"starts": host.starts, "overlaps": host.overlaps, "finished": host.finished,
                                  "snapshots": host.snapshots, "now": now} for (kind, number), host in HOSTS.items()}


async def reply(send, status: int, body: str) -> None:
    await send({"type": "http.response.start", "status": status, "headers": [(b"content-type", b"application/json")]})
    await send({"type": "http.response.body", "body": body.encode()})


async def app(scope, receive, send):
    if scope["type"] != "http":
        return
    if scope["path"] == "/stats":
        return await reply(send, 200, json.dumps(stats()))
    _, _, kind, number, rest = scope["path"].split("/", 4)  # /h/<kind>/<number>/...
    path = "/" + rest
    query = {key: values[0] for key, values in parse_qs(scope["query_string"].decode()).items()}
    host = HOSTS.setdefault((kind, number), Host())
    now = time.time()
    if path == "/v1/snapshot/system":
        if host.in_flight or now - host.last_done < 3:  # whatever order the poller asks in
            host.overlaps += 1
        host.starts.append(now)
    snapshot = path == "/v1/pcap/snapshot"
    if snapshot:
        host.snapshots += 1
    else:
        host.in_flight += 1
    try:
        await asyncio.sleep(3600 if kind == "dead" else SNAPSHOT_DELAY if snapshot
                            else SLOW_DELAY if kind.endswith("slow") else FAST_DELAY)
    finally:
        if not snapshot:
            host.in_flight -= 1
    body = answer(host, kind, path, query, time.time())
    if path == "/v1/snapshot/virtual_machines":
        host.finished += 1
    host.last_done = time.time()
    await reply(send, 200 if body else 404, body or '{"detail": "Not Found"}')


if __name__ == "__main__":
    for name, expected in SIZES_KB.items():
        text = envelope(name, False, time.time())
        assert json.loads(text)["data"], name
        size = len(text) / 1000
        print(f"{name:17} {size:6.1f} KB (measured {expected})")
        assert 0.75 * expected <= size <= 1.25 * expected, f"{name}: {size:.1f} KB is far from the measured {expected} KB"
    cpu = json.loads(answer(Host(), "fast", "/api/v1/samples/cpu", {"since": str(time.time() - 60)}, time.time()))
    assert 58 <= len(cpu["samples"]) <= 61, len(cpu["samples"])

    async def overlap_check():
        async def get(path):
            sent = []

            async def send(message):
                sent.append(message)
            await app({"type": "http", "path": "/h/fast/0" + path, "query_string": b""}, None, send)
        for path in ("/v1/snapshot/system", "/v1/logs", "/v1/snapshot/virtual_machines"):
            await get(path)
        host = HOSTS["fast", "0"]
        assert (host.finished, host.overlaps) == (1, 0), (host.finished, host.overlaps)
        host.last_done -= 60
        await asyncio.gather(get("/v1/snapshot/storage"), get("/v1/snapshot/system"))  # logs already answered
        assert host.overlaps == 1, host.overlaps

    asyncio.run(overlap_check())
    print("ok")
