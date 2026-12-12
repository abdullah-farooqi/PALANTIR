from __future__ import annotations

import time
import threading
from collections import deque
from typing import Any

import psutil

import agent_config
from common import _mean, _parse_proc_net_dev, _read_text


_CPU_FIELDS = ("user", "nice", "system", "idle", "iowait", "irq", "softirq", "steal")


def _read_cpu_stat() -> dict[str, tuple[float, ...]] | None:
    """Cumulative CPU time counters: {"cpu": (...), "cpu0": (...), ...} or None when unreadable."""
    counters: dict[str, tuple[float, ...]] = {}
    for line in _read_text(agent_config.HOST_PROC / "stat", 1_000_000).splitlines():
        if not line.startswith("cpu"):
            continue
        parts = line.split()
        name = parts[0]
        if name != "cpu" and not name[3:].isdigit():
            continue
        try:
            values = [float(item) for item in parts[1:9]]
        except ValueError:
            continue
        if len(values) < 8:
            values += [0.0] * (8 - len(values))
        counters[name] = tuple(values)
    if "cpu" in counters:
        return counters
    # /proc/stat unreadable: fall back to psutil (it reads the same counters)
    try:
        total = psutil.cpu_times()
        per_core = psutil.cpu_times(percpu=True)
    except Exception:
        return None
    pick = lambda item: tuple(float(getattr(item, field, 0.0) or 0.0) for field in _CPU_FIELDS)  # noqa: E731
    counters = {"cpu": pick(total)}
    for index, item in enumerate(per_core):
        counters[f"cpu{index}"] = pick(item)
    return counters


def _cpu_delta(previous: tuple[float, ...], current: tuple[float, ...]) -> dict[str, float] | None:
    """Percentages for one interval, or None if the counters went backwards / nothing elapsed."""
    delta = [now - before for now, before in zip(current, previous)]
    if any(item < 0 for item in delta):
        return None  # counter reset or CPU hot-plug
    user, nice, system, idle, iowait, irq, softirq, steal = delta
    total = user + nice + system + idle + iowait + irq + softirq + steal
    if total <= 0:
        return None
    busy = total - idle - iowait  # iowait is time the CPU could not do anything else: idle, like top/psutil

    def pct(value: float) -> float:
        return round(max(0.0, min(100.0, value * 100.0 / total)), 2)

    return {
        "cpu_pct": pct(busy),
        "user": pct(user), "nice": pct(nice), "system": pct(system), "idle": pct(idle),
        "iowait": pct(iowait), "irq": pct(irq), "softirq": pct(softirq), "steal": pct(steal),
    }


def _note_sampler_error(sampler: Any, name: str, exc: Exception) -> None:
    message = f"{type(exc).__name__}: {exc}"
    if sampler.last_error != message:  # log each distinct failure once, not every second
        print(f"[palantir-collector] {name} sampler error: {message}", flush=True)
    sampler.last_error = message


class _CpuSampler:
    """Background thread: one timestamped CPU sample per interval, kept in a ring buffer."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._samples: deque[dict[str, Any]] = deque(maxlen=agent_config.CPU_SAMPLE_BUFFER)
        self._previous: dict[str, tuple[float, ...]] | None = None
        self._thread: threading.Thread | None = None
        self.last_error: str | None = None

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._thread = threading.Thread(target=self._run, name="palantir-cpu-sampler", daemon=True)
        self._thread.start()

    def _run(self) -> None:
        next_tick = time.monotonic()
        while True:
            try:
                self.tick()
                self.last_error = None
            except Exception as exc:
                _note_sampler_error(self, "cpu", exc)
            next_tick += agent_config.CPU_SAMPLE_INTERVAL
            delay = next_tick - time.monotonic()
            if delay < -10 * agent_config.CPU_SAMPLE_INTERVAL:  # the host was suspended / we fell far behind: re-sync
                next_tick = time.monotonic()
                delay = 0.0
            time.sleep(max(0.0, delay))

    def tick(self) -> dict[str, Any] | None:
        current = _read_cpu_stat()
        stamp = time.time()
        if current is None:
            self._previous = None
            return None
        previous, self._previous = self._previous, current
        if previous is None or "cpu" not in previous:
            return None
        total = _cpu_delta(previous["cpu"], current["cpu"])
        if total is None:
            return None
        cores: list[float | None] = []
        for name in sorted((key for key in current if key != "cpu"), key=lambda key: int(key[3:])):
            stats = _cpu_delta(previous[name], current[name]) if name in previous else None
            cores.append(stats["cpu_pct"] if stats else None)
        sample = {
            "t": round(stamp, 3),
            "cpu_pct": total["cpu_pct"],
            "cores": cores,
            "times": {key: value for key, value in total.items() if key != "cpu_pct"},
        }
        with self._lock:
            self._samples.append(sample)
        return sample

    # ---- readers -------------------------------------------------------------------------
    def current(self, window: int = agent_config.CPU_CURRENT_WINDOW) -> dict[str, Any] | None:
        """Mean of the last `window` samples, or None when sampling is not producing fresh data."""
        with self._lock:
            recent = list(self._samples)[-max(1, window):]
        if not recent:
            return None
        if time.time() - recent[-1]["t"] > max(5.0, 4 * agent_config.CPU_SAMPLE_INTERVAL):
            return None  # sampler stalled: report "no data" instead of a stale number
        cores: list[float] = []
        width = max(len(sample["cores"]) for sample in recent)
        for index in range(width):
            values = [s["cores"][index] for s in recent if index < len(s["cores"]) and s["cores"][index] is not None]
            if values:
                cores.append(round(sum(values) / len(values), 2))
        times = {key: round(_mean([s["times"][key] for s in recent]) or 0.0, 2) for key in recent[-1]["times"]}
        return {
            "cpu_pct": round(_mean([s["cpu_pct"] for s in recent]) or 0.0, 2),
            "cores": cores,
            "times": times,
            "window_samples": len(recent),
            "t": recent[-1]["t"],
        }

    def history(self, count: int = 60) -> list[float]:
        with self._lock:
            return [sample["cpu_pct"] for sample in list(self._samples)[-count:]]

    def count(self) -> int:
        with self._lock:
            return len(self._samples)

    def since(self, since: float, limit: int) -> list[dict[str, Any]]:
        with self._lock:
            fresh = [sample for sample in self._samples if sample["t"] > since]
        # `times` is the user/system/iowait/steal split of the same second, so a chart can stack the total.
        return [{"t": sample["t"], "cpu_pct": sample["cpu_pct"], "times": sample["times"]} for sample in fresh[-limit:]]


class _RateSampler:
    """Background thread: per-process CPU %, per-interface network and per-disk I/O *rates*.

    Every rate is a counter delta divided by the real elapsed time between two reads, so a
    value is only reported once two reads exist.  Unknown stays None - it is never guessed.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        # pid -> (create_time, cpu_seconds) / pid -> (create_time, % of one core)
        self._proc_prev: dict[int, tuple[float, float]] = {}
        self._proc_rates: dict[int, tuple[float, float]] = {}
        self._net_prev: dict[str, dict[str, int]] = {}
        self._net_rates: dict[str, dict[str, float]] = {}
        self._disk_prev: dict[str, Any] = {}
        self._disk_rates: dict[str, dict[str, float]] = {}
        self._last_ts: float | None = None
        self._updated_at: float | None = None
        self.last_error: str | None = None

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._thread = threading.Thread(target=self._run, name="palantir-rate-sampler", daemon=True)
        self._thread.start()

    def _run(self) -> None:
        next_tick = time.monotonic()
        while True:
            try:
                self.tick()
                self.last_error = None
            except Exception as exc:
                _note_sampler_error(self, "rate", exc)
            next_tick += agent_config.RATE_SAMPLE_SECONDS
            delay = next_tick - time.monotonic()
            if delay < -10 * agent_config.RATE_SAMPLE_SECONDS:
                next_tick = time.monotonic()
                delay = 0.0
            time.sleep(max(0.0, delay))

    def tick(self) -> None:
        stamp = time.monotonic()
        wall = time.time()
        proc_now: dict[int, tuple[float, float]] = {}
        for proc in psutil.process_iter(attrs=["pid", "cpu_times", "create_time"]):
            info = proc.info
            times = info.get("cpu_times")
            created = info.get("create_time")
            if times is None or created is None:
                continue
            proc_now[info["pid"]] = (float(created), float(times.user + times.system))
        net_now = _parse_proc_net_dev()
        try:
            disk_now = psutil.disk_io_counters(perdisk=True, nowrap=True) or {}
        except (OSError, RuntimeError):
            disk_now = {}

        with self._lock:
            elapsed = (stamp - self._last_ts) if self._last_ts is not None else None
            if elapsed and elapsed > 0.5:
                proc_rates: dict[int, tuple[float, float]] = {}
                for pid, (created, cpu_seconds) in proc_now.items():
                    previous = self._proc_prev.get(pid)
                    if previous is None:
                        continue  # appeared since the last read: genuinely not measurable yet
                    # create_time is derived from the boot time and drifts by a fraction of a second between
                    # reads, so it must be compared with a tolerance - an exact match silently dropped
                    # real processes.  A different start time means the PID was reused: skip it.
                    if abs(created - previous[0]) > agent_config.PID_REUSE_TOLERANCE_SECONDS or cpu_seconds < previous[1]:
                        continue
                    proc_rates[pid] = (created, (cpu_seconds - previous[1]) * 100.0 / elapsed)  # % of ONE core
                net_rates: dict[str, dict[str, float]] = {}
                for name, counters in net_now.items():
                    before = self._net_prev.get(name)
                    if not before:
                        continue
                    rates: dict[str, float] = {}
                    for label, key in (("rx_bytes_per_sec", "bytes_recv"), ("tx_bytes_per_sec", "bytes_sent"),
                                       ("rx_packets_per_sec", "packets_recv"), ("tx_packets_per_sec", "packets_sent")):
                        change = counters.get(key, 0) - before.get(key, 0)
                        if change >= 0:  # negative = counter reset (reboot / interface re-created)
                            rates[label] = round(change / elapsed, 2)
                    if rates:
                        net_rates[name] = rates
                disk_rates: dict[str, dict[str, float]] = {}
                for name, counters in disk_now.items():
                    before = self._disk_prev.get(name)
                    if before is None:
                        continue
                    rates = {}
                    for label, attribute in (("read_bytes_per_sec", "read_bytes"), ("write_bytes_per_sec", "write_bytes"),
                                             ("read_iops", "read_count"), ("write_iops", "write_count")):
                        change = getattr(counters, attribute, 0) - getattr(before, attribute, 0)
                        if change >= 0:
                            rates[label] = round(change / elapsed, 2)
                    busy_now = getattr(counters, "busy_time", None)
                    busy_before = getattr(before, "busy_time", None)
                    if busy_now is not None and busy_before is not None:
                        busy_ms_diff = busy_now - busy_before
                        if busy_ms_diff >= 0 and elapsed > 0:
                            rates["busy_pct"] = round(min(100.0, (busy_ms_diff / (elapsed * 1000.0)) * 100.0), 1)
                    if rates:
                        disk_rates[name] = rates
                self._proc_rates, self._net_rates, self._disk_rates = proc_rates, net_rates, disk_rates
                self._updated_at = wall
            self._proc_prev, self._net_prev, self._disk_prev, self._last_ts = proc_now, net_now, dict(disk_now), stamp

    def fresh(self) -> bool:
        return self._updated_at is not None and time.time() - self._updated_at <= max(30.0, 4 * agent_config.RATE_SAMPLE_SECONDS)

    def process_rates(self) -> dict[int, tuple[float, float]]:
        with self._lock:
            return dict(self._proc_rates) if self.fresh() else {}

    def network_rates(self) -> dict[str, dict[str, float]]:
        with self._lock:
            return {name: dict(rates) for name, rates in self._net_rates.items()} if self.fresh() else {}

    def disk_rates(self) -> dict[str, dict[str, float]]:
        with self._lock:
            return {name: dict(rates) for name, rates in self._disk_rates.items()} if self.fresh() else {}


_CPU_SAMPLER = _CpuSampler()


_RATE_SAMPLER = _RateSampler()


def _start_samplers() -> None:
    _CPU_SAMPLER.start()
    _RATE_SAMPLER.start()
