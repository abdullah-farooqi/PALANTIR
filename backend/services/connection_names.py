"""Names for grouped connections: the server name the traffic asked for, and the program on the host.

A server name comes from the capture (TLS or QUIC server name, or the HTTP Host header). A program
comes from the host's telemetry, which samples open sockets every 10 s to 2 min, so a short
connection can be missed. An empty list means "not known", never "none".
"""

import ipaddress
from datetime import timedelta
from typing import Any

from sqlalchemy import Integer, any_, column, func, literal, select
from sqlalchemy.dialects.postgresql import ARRAY, JSONB
from sqlalchemy.ext.asyncio import AsyncSession

from models.collection_settings import MAX_INTERVAL_SECONDS
from models.metric import MetricSnapshot
from models.node import MonitoredNode
from models.pcap_analysis import PcapAnalysisRuns, PcapArtifacts, PcapFlows
from services.pcap_views import host_name
from services.timeline import _address

_NAME_SOURCES = ("tls_client_hello", "tls_ja4", "http_request")
_MAX_NAMES = 5  # per cell
# shortcut: at the shortest interval this is under three hours of samples; raise it if captures grow longer.
_MAX_SAMPLES = 1000
_Group = tuple[str, str, int | None, str]  # client, server, server port, protocol


def _group(client: Any, server: Any, port: int | None, protocol: str) -> _Group:
    return str(client), str(server), port, protocol


def _host_name(artifact_type: str, metadata: dict[str, Any]) -> str | None:
    if artifact_type != "http_request":
        return metadata.get("sni") or None
    name = host_name((metadata.get("headers") or {}).get("host"))
    try:
        ipaddress.ip_address(name or "")
    except ValueError:
        return name
    return None  # an address is already on the row


async def _server_names(session: AsyncSession, run_id: str, servers: set[str]) -> dict[_Group, set[str]]:
    rows = await session.execute(
        select(PcapFlows.src_ip, PcapFlows.dst_ip, PcapFlows.dst_port, PcapFlows.protocol,
               PcapArtifacts.artifact_type, PcapArtifacts.metadata_json)
        .join(PcapFlows, PcapArtifacts.flow_id == PcapFlows.id)
        .where(PcapArtifacts.run_id == run_id, PcapArtifacts.artifact_type.in_(_NAME_SOURCES),
               PcapFlows.dst_ip.in_(servers))
        .order_by(PcapArtifacts.id)
    )
    found: dict[_Group, set[str]] = {}
    for client, server, port, protocol, artifact_type, metadata in rows.all():
        name = _host_name(artifact_type, metadata or {})
        if name:
            found.setdefault(_group(client, server, port, protocol), set()).add(name)
    return found


async def _sampled_sockets(session: AsyncSession, run_id: str, ports: set[int]) -> list[dict[str, Any]]:
    """Sockets on these ports that the host reported around the time of the capture, oldest first."""
    node_id, offset = (await session.execute(
        select(MonitoredNode.id, MonitoredNode.clock_offset_seconds)
        .join(PcapAnalysisRuns, PcapAnalysisRuns.node_id == MonitoredNode.id)
        .where(PcapAnalysisRuns.run_id == run_id)
    )).one()
    first, last = (await session.execute(
        select(func.min(PcapFlows.first_seen), func.max(PcapFlows.last_seen)).where(PcapFlows.run_id == run_id)
    )).one()
    if first is None or not ports:
        return []
    # Captures carry the host's clock and telemetry the server's; one interval of margin each side.
    behind = timedelta(seconds=offset or 0.0)
    margin = timedelta(seconds=MAX_INTERVAL_SECONDS)
    samples = (
        select(MetricSnapshot.data, MetricSnapshot.collected_at)
        .where(MetricSnapshot.node_id == node_id, MetricSnapshot.category == "connections",
               MetricSnapshot.collected_at.between(first - behind - margin, last - behind + margin))
        .order_by(MetricSnapshot.collected_at).limit(_MAX_SAMPLES).subquery()
    )
    # The database drops other ports: a busy host has hundreds of thousands of sampled sockets.
    socket = func.jsonb_array_elements(samples.c.data["data"]["sockets"]).table_valued(
        column("value", JSONB), joins_implicitly=True)
    wanted = literal(sorted(ports), ARRAY(Integer))  # one query value, however many ports
    return list((await session.execute(
        select(socket.c.value).select_from(samples, socket)
        .where(socket.c.value["local_port"].astext.cast(Integer) == any_(wanted),
               socket.c.value["remote_port"].astext.cast(Integer) == any_(wanted))
        .order_by(samples.c.collected_at)
    )).scalars().all())


def _socket_owners(sockets: list[dict[str, Any]], wanted: set[tuple]) -> dict[tuple, dict[str, Any]]:
    """Which program held each wanted socket, keyed by (protocol, its end, the other end)."""
    owners: dict[tuple, dict[str, Any]] = {}
    for row in sockets:
        key = (row.get("type"), (_address(row.get("local_address")), row.get("local_port")),
               (_address(row.get("remote_address")), row.get("remote_port")))
        process = row.get("process") or row.get("owner_name")
        if process and key in wanted:
            owners[key] = {"process": process, "pid": row.get("pid") or row.get("owner_pid")}
    return owners


def _programs(owners: list[dict[str, Any]]) -> list[dict[str, Any]]:
    unique = {(owner["process"], owner["pid"]) for owner in owners}
    return [{"name": name, "pid": pid} for name, pid in sorted(unique, key=str)[:_MAX_NAMES]]


async def add_names(session: AsyncSession, run_id: str, items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The connection rows with server_names, client_programs and server_programs added."""
    if not items:
        return items
    wanted = {_group(i["client_ip"], i["server_ip"], i["server_port"], i["protocol"]) for i in items}
    names = await _server_names(session, run_id, {group[1] for group in wanted})
    clients: dict[_Group, list] = {}
    servers: dict[_Group, list] = {}
    # Filtered by the page's addresses: a query takes 32,767 values at most, and ports alone can exceed that.
    flows = (await session.execute(
        select(PcapFlows.src_ip, PcapFlows.src_port, PcapFlows.dst_ip, PcapFlows.dst_port, PcapFlows.protocol)
        .where(PcapFlows.run_id == run_id, PcapFlows.src_ip.in_({group[0] for group in wanted}),
               PcapFlows.dst_ip.in_({group[1] for group in wanted}))
    )).all()
    ends = []
    for src, sport, dst, dport, protocol in flows:
        group = _group(src, dst, dport, protocol)
        if group in wanted:
            client, server = (_address(src), sport or 0), (_address(dst), dport or 0)
            ends.append((group, (protocol, client, server), (protocol, server, client)))
    keys = {key for _group_, outbound, inbound in ends for key in (outbound, inbound)}
    owners = _socket_owners(await _sampled_sockets(session, run_id, {end[1] for key in keys for end in key[1:]}), keys)
    for group, outbound, inbound in ends:
        if owner := owners.get(outbound):
            clients.setdefault(group, []).append(owner)
        if owner := owners.get(inbound):
            servers.setdefault(group, []).append(owner)

    def named(item: dict[str, Any]) -> dict[str, Any]:
        group = _group(item["client_ip"], item["server_ip"], item["server_port"], item["protocol"])
        return {
            **item,
            "server_names": sorted(names.get(group, ()))[:_MAX_NAMES],
            "client_programs": _programs(clients.get(group, [])),
            "server_programs": _programs(servers.get(group, [])),
        }

    return [named(item) for item in items]
