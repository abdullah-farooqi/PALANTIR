from __future__ import annotations

import os

from fastapi import FastAPI
import heartbeat
import stream

import agent_config
from routes import actions, capture, telemetry
from canonical import COLLECTORS, PLATFORM
from collectors.logs import collect_logs
from collectors import identity
from collectors.system import _host_machine_id
from routes.capture import _PCAP_MANAGER
from samplers import _start_samplers

app = FastAPI(title=PLATFORM.title, version=agent_config.APP_VERSION)
app.include_router(telemetry.router)
app.include_router(capture.router)
app.include_router(actions.router)
_start_samplers()


@app.on_event("startup")
def _start_pcap_manager() -> None:
    _PCAP_MANAGER.start_maintenance()  # old captures expire even while capture is off
    if agent_config.PCAP_ENABLED and not _PCAP_MANAGER.start():
        print(f"[palantir-collector] PCAP capture did not start: {_PCAP_MANAGER.status()['last_error']}", flush=True)


@app.on_event("shutdown")
def _stop_pcap_manager() -> None:
    _PCAP_MANAGER.stop()


@app.on_event("startup")
def _start_cloud_identity() -> None:
    identity.start_background_refresh()  # a no-op unless the hardware labels name a cloud with a metadata reader


@app.on_event("shutdown")
def _stop_cloud_identity() -> None:
    identity.stop_background_refresh()


@app.on_event("startup")
def _warn_open_collector() -> None:
    if not agent_config.AGENT_TOKEN and agent_config.ALLOW_ANONYMOUS_KILL:
        print("[palantir-collector] WARNING: no key and PALANTIR_ALLOW_ANON_KILL=1: any caller can read this host and control it", flush=True)
    elif not agent_config.AGENT_TOKEN:
        print("[palantir-collector] PALANTIR_AGENT_TOKEN is unset: every route except /healthz answers 503 until host setup is run again", flush=True)


@app.on_event("startup")
def _start_heartbeat() -> None:
    master_url = os.getenv("PALANTIR_MASTER_URL", "").strip()
    if not master_url or os.getenv("PALANTIR_STREAM", "").strip() == "1":  # a streaming host has no address to report
        return
    if not agent_config.AGENT_TOKEN:
        print("[palantir-collector] heartbeat needs PALANTIR_AGENT_TOKEN; not started", flush=True)
        return
    heartbeat.start(
        master_url=master_url, token=agent_config.AGENT_TOKEN, machine_id=_host_machine_id,
        port=int(os.getenv("PALANTIR_COLLECTOR_PORT", "20000")),
        override=os.getenv("PALANTIR_ADVERTISE_URL", "").strip(),
        ca_file=os.getenv("PALANTIR_MASTER_CA", "").strip(),
        log=lambda message: print(message, flush=True),
    )


@app.on_event("startup")
def _start_stream() -> None:
    if os.getenv("PALANTIR_STREAM", "").strip() != "1":
        return
    master_url = os.getenv("PALANTIR_MASTER_URL", "").strip()
    if not master_url or not agent_config.AGENT_TOKEN:
        print("[palantir-collector] streaming needs PALANTIR_MASTER_URL and PALANTIR_AGENT_TOKEN; not started", flush=True)
        return
    stream.start(
        master_url=master_url, key=agent_config.AGENT_TOKEN, machine_id=_host_machine_id, collectors=COLLECTORS,
        read_logs=lambda since, limit: collect_logs(since, limit), ca_file=os.getenv("PALANTIR_MASTER_CA", "").strip(),
        version=agent_config.APP_VERSION, log=lambda message: print(message, flush=True), capabilities=telemetry.capability_report,
    )
