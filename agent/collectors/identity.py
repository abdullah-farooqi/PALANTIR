"""Which cloud, if any, this host runs in, and the few facts the cloud's metadata service gives about it.

The host's own hardware labels (DMI) decide first and cost nothing. Only for AWS, Google and Azure is the
link-local metadata service asked, and only for the exact requests in `_ALLOWED`: never credentials, tokens
for other services, user data, account or subscription numbers. The answer is cached and refreshed in a
background thread, so a slow or missing metadata service can never delay a category reply.
"""

from __future__ import annotations

import copy
import re
import threading
from typing import Any, Callable

import httpx

import agent_config
from collectors import windows
from common import _now, _read_first_line

_METADATA_HOST = "http://169.254.169.254"
_MAX_BODY_BYTES = 65_536
_MAX_VALUE_CHARS = 100
_REFRESH_SECONDS = 3600.0
_RETRY_SECONDS = 300.0
_AZURE_ASSET_TAG = "7783-7084-3265-9085-8269-3286-77"  # the same value on every Azure VM

# Every request this module may ever send. Anything else raises before a byte leaves the host.
_ALLOWED = frozenset({
    ("PUT", "/latest/api/token"),
    ("GET", "/latest/dynamic/instance-identity/document"),
    ("GET", "/computeMetadata/v1/instance/id"),
    ("GET", "/computeMetadata/v1/instance/machine-type"),
    ("GET", "/computeMetadata/v1/instance/zone"),
    ("GET", "/metadata/instance/compute"),
})

_LOCK = threading.Lock()
_STATE: dict[str, Any] = {"cloud": None}
_STOP = threading.Event()
_THREAD: dict[str, threading.Thread | None] = {"refresher": None}


def read_dmi() -> dict[str, str]:
    if agent_config.WINDOWS:
        return windows.read_dmi()
    folder = agent_config.HOST_SYS / "class/dmi/id"
    names = ("sys_vendor", "product_name", "product_version", "bios_vendor", "board_asset_tag", "chassis_asset_tag")
    return {name: _read_first_line(folder / name, 128) or "" for name in names}


def detect_provider(dmi: dict[str, str]) -> tuple[str | None, str | None]:
    """(provider, how it was found). Clouds with no metadata reader here are still named."""
    vendor, product = dmi.get("sys_vendor", "").lower(), dmi.get("product_name", "").lower()
    version, tag = dmi.get("product_version", "").lower(), dmi.get("chassis_asset_tag", "")
    if tag == _AZURE_ASSET_TAG:
        return "azure", "dmi"
    if "amazon" in vendor or "amazon" in version or "amazon ec2" in dmi.get("bios_vendor", "").lower():
        return "aws", "dmi"
    if vendor == "google" or "google compute engine" in product:
        return "gcp", "dmi"
    if "oraclecloud.com" in tag.lower():
        return "oracle", "dmi"
    for name in ("digitalocean", "hetzner", "vultr"):
        if vendor == name:
            return name, "dmi"
    if "alibaba cloud" in vendor or "alibaba cloud" in product:
        return "alibaba", "dmi"
    return None, None


def _new_client() -> httpx.Client:
    # No proxy settings (a proxy must never see or answer this request), no redirects, one second to connect.
    return httpx.Client(timeout=httpx.Timeout(2.0, connect=1.0), trust_env=False, follow_redirects=False)


def _request(client: httpx.Client, method: str, path: str, headers: dict[str, str] | None = None,
             params: dict[str, str] | None = None) -> httpx.Response:
    if (method, path) not in _ALLOWED:
        raise ValueError(f"{method} {path} is not an allowed metadata request")
    # Streamed, so a service that never stops sending is cut off at the limit instead of being read into memory.
    with client.stream(method, f"{_METADATA_HOST}{path}", headers=headers, params=params) as response:
        response.raise_for_status()
        body = b""
        for chunk in response.iter_bytes():
            body += chunk
            if len(body) > _MAX_BODY_BYTES:
                raise ValueError("metadata answer is too large")
        return httpx.Response(response.status_code, content=body)


def _clean(value: Any) -> str | None:
    text = "" if value is None else str(value).strip()
    return text[:_MAX_VALUE_CHARS] or None


def _last_segment(value: str) -> str:
    return value.rsplit("/", 1)[-1]


def _fetch_aws(client: httpx.Client) -> dict[str, str | None]:
    headers: dict[str, str] | None = None
    try:
        token = _request(client, "PUT", "/latest/api/token", {"X-aws-ec2-metadata-token-ttl-seconds": "60"}).text.strip()
        headers = {"X-aws-ec2-metadata-token": token}
    except (httpx.HTTPStatusError, httpx.ReadTimeout):
        # The service answered with an error, or the token reply never came back (a hop limit of 1 drops it
        # for containers on a bridge network). Try the older tokenless read; it only works where IMDSv1 is allowed.
        pass
    document = _request(client, "GET", "/latest/dynamic/instance-identity/document", headers).json()
    if not isinstance(document, dict):
        raise ValueError("unexpected AWS identity document")
    return {"instance_id": _clean(document.get("instanceId")), "instance_type": _clean(document.get("instanceType")),
            "region": _clean(document.get("region")), "zone": _clean(document.get("availabilityZone"))}


_AWS_INSTANCE_ID = re.compile(r"i-[0-9a-f]{8,17}")
_AWS_INSTANCE_TYPE = re.compile(r"[a-z][a-z0-9-]*[0-9][a-z0-9-]*\.[a-z0-9-]+")


def _aws_labels_metadata(dmi: dict[str, str]) -> dict[str, str | None] | None:
    """What a Nitro instance's own labels say when the metadata service cannot be reached: product_name is the
    instance type and board_asset_tag the instance id (measured on Amazon Linux 2023). Region and zone are not
    in the labels. Older Xen instances have neither, so nothing is reported for them."""
    if dmi.get("sys_vendor") != "Amazon EC2":
        return None
    instance_id = dmi.get("board_asset_tag", "")
    instance_type = dmi.get("product_name", "")
    found = {"instance_id": instance_id if _AWS_INSTANCE_ID.fullmatch(instance_id) else None,
             "instance_type": instance_type if _AWS_INSTANCE_TYPE.fullmatch(instance_type) else None,
             "region": None, "zone": None}
    return found if found["instance_id"] or found["instance_type"] else None


def _fetch_gcp(client: httpx.Client) -> dict[str, str | None]:
    headers = {"Metadata-Flavor": "Google"}

    def get(name: str) -> str:
        return _request(client, "GET", f"/computeMetadata/v1/instance/{name}", headers).text.strip()

    zone = _last_segment(get("zone"))  # "projects/<number>/zones/<zone>": the project number is not kept
    return {"instance_id": _clean(get("id")), "instance_type": _clean(_last_segment(get("machine-type"))),
            "region": _clean(zone.rsplit("-", 1)[0]) if "-" in zone else None, "zone": _clean(zone)}


def _fetch_azure(client: httpx.Client) -> dict[str, str | None]:
    compute = _request(client, "GET", "/metadata/instance/compute", {"Metadata": "true"},
                       {"api-version": "2021-02-01", "format": "json"}).json()
    if not isinstance(compute, dict):
        raise ValueError("unexpected Azure compute document")
    return {"instance_id": _clean(compute.get("vmId")), "instance_type": _clean(compute.get("vmSize")),
            "region": _clean(compute.get("location")), "zone": _clean(compute.get("zone"))}


_FETCHERS: dict[str, Callable[[httpx.Client], dict[str, str | None]]] = {
    "aws": _fetch_aws, "gcp": _fetch_gcp, "azure": _fetch_azure,
}


def _block(provider: str | None, how: str | None) -> dict[str, Any]:
    if provider is None:
        status = "not_applicable"
    elif provider not in _FETCHERS:
        status = "dmi_only"
    elif not agent_config.CLOUD_METADATA_ENABLED:
        status = "disabled"
    else:
        status = "pending"
    return {"provider": provider, "detected_by": how, "metadata": None, "metadata_source": None,
            "metadata_status": status, "metadata_error": None, "fetched_at": None}


def snapshot() -> dict[str, Any]:
    """The cached answer. Never touches the network: a first call only reads the hardware labels."""
    with _LOCK:
        if _STATE["cloud"] is None:
            _STATE["cloud"] = _block(*detect_provider(read_dmi()))
        return copy.deepcopy(_STATE["cloud"])


def refresh(client: httpx.Client | None = None) -> None:
    """One probe: re-read the labels and, for a cloud with a reader, ask its metadata service."""
    if agent_config.WINDOWS:
        windows.refresh_chassis_tag()
    dmi = read_dmi()
    block = _block(*detect_provider(dmi))
    with _LOCK:
        previous = _STATE["cloud"]
    if block["metadata_status"] == "pending":
        own_client = client is None
        client = client or _new_client()
        try:
            block["metadata"] = _FETCHERS[block["provider"]](client)
            block.update(metadata_status="available", metadata_source="metadata_service", fetched_at=_now())
        except (httpx.HTTPError, ValueError, KeyError, TypeError, RecursionError) as exc:  # RecursionError: a deeply nested JSON body
            block.update(metadata_status="unreachable", metadata_error=f"{type(exc).__name__}: {exc}"[:200])
            _keep_best_known(block, previous, dmi)
        finally:
            if own_client:
                client.close()
    with _LOCK:
        _STATE["cloud"] = block


def _keep_best_known(block: dict[str, Any], previous: dict[str, Any] | None, dmi: dict[str, str]) -> None:
    """When the service cannot be read: the last answer from it, else what the hardware labels say."""
    if previous and previous["provider"] == block["provider"] and previous["metadata_source"] == "metadata_service":
        block.update(metadata=previous["metadata"], metadata_source="metadata_service", fetched_at=previous["fetched_at"])
    elif block["provider"] == "aws":
        labels = _aws_labels_metadata(dmi)
        if labels:
            block.update(metadata=labels, metadata_source="dmi_labels")


def _loop() -> None:
    while not _STOP.is_set():
        try:
            refresh()
        except Exception as exc:  # the thread must outlive one odd answer; the failure is shown, not hidden
            print(f"[palantir-collector] cloud identity refresh failed: {type(exc).__name__}: {exc}", flush=True)
        _STOP.wait(_RETRY_SECONDS if snapshot()["metadata_status"] in {"unreachable", "pending"} else _REFRESH_SECONDS)


def start_background_refresh() -> bool:
    """Start the hourly refresh once. False when it is switched off or already running."""
    if not agent_config.CLOUD_METADATA_ENABLED:
        return False
    with _LOCK:
        running = _THREAD["refresher"]
        if running is not None and running.is_alive():
            return False
        _STOP.clear()
        _THREAD["refresher"] = threading.Thread(target=_loop, name="palantir-cloud-identity", daemon=True)
        _THREAD["refresher"].start()
    return True


def stop_background_refresh() -> None:
    _STOP.set()


def reset() -> None:
    """Forget the cached answer (tests, and after the host's labels change)."""
    with _LOCK:
        _STATE["cloud"] = None
