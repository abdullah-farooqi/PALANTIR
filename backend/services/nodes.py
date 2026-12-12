import hmac
import logging
from typing import List, Optional
from datetime import datetime, timezone
import httpx
from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession
from core.config import settings
from core.security import ensure_collector_host_allowed, validate_collector_url
from integrations.agent.client import AgentCollectorClient
from models.node import MonitoredNode
from models.alert import AlertEvent

logger = logging.getLogger(__name__)


class CollectorUnavailable(Exception):
    """The PALANTIR host collector could not be reached or returned an unusable response."""


class EnrollmentDenied(Exception):
    """The enroll token tried to change a host without proving it is that host."""


def _why_unreachable(exc: Exception) -> str:
    """A reason for the caller. Fixed wording only: the address is the caller's choice, so its reply is not echoed."""
    cause = exc.__cause__
    if isinstance(cause, httpx.HTTPStatusError):
        code = cause.response.status_code
        if code in (401, 403):
            return "the collector refused the key"
        if code == 503:
            return "the collector has no key set (run host setup again on that host)"
        return f"the address answered with HTTP {code}"
    if isinstance(cause, httpx.TimeoutException):
        return "no answer in time (a firewall may be blocking the port, or the address is wrong)"
    if isinstance(cause, httpx.ConnectError):
        return "could not connect (is the collector running, and the address right?)"
    return "the address did not answer like a PALANTIR collector"


def _enroll_refusal(node: MonitoredNode, collector_url: str, agent_token: Optional[str]) -> Optional[str]:
    """Why the enroll token may not change this record (None: it may). The enroll token is on every host,
    so by itself it may not change a record that is not the caller's."""
    if not node.active:
        return "This host is deactivated on the master. An admin must register it again."
    if node.agent_token:
        if agent_token and hmac.compare_digest(node.agent_token.encode(), agent_token.encode()):
            return None
        return "The master holds a different key for this host. An admin must register it again with this host's key."
    if node.collector_url != collector_url:
        return "The master knows this host at another address. An admin must register it again at this address."
    return None


class NodeService:
    @staticmethod
    async def register_node(
        hostname: str,
        session: AsyncSession,
        collector_url: str,
        os_type: str = "linux",
        agent_token: Optional[str] = None,
        enroll_only: bool = False,
    ) -> MonitoredNode:
        """Register (or update) a node using PALANTIR host collector."""
        if not collector_url:
            raise ValueError("collector_url is required")
        collector_url = validate_collector_url(collector_url)
        if enroll_only and not agent_token:
            # The enroll token is on every host and the address is the caller's choice: without a key of its own the
            # master would call that address with the shared key and hand it over.
            raise EnrollmentDenied(
                "The enroll token needs this host's own key. Run host setup again without PALANTIR_AGENT_TOKEN so the host makes one."
            )
        if not agent_token and not settings.ALLOW_SHARED_AGENT_TOKEN:
            raise ValueError("This host needs a key of its own: run host setup on it again, or give its key (the shared key is turned off).")
        await ensure_collector_host_allowed(collector_url)
        os_type = os_type.strip().lower() if os_type else "linux"

        try:
            collector = AgentCollectorClient(collector_url, token=agent_token)
            info = await collector.info()
        except Exception as exc:
            logger.warning("Host collector unreachable during enrollment for %s: %s", hostname, exc)
            raise CollectorUnavailable(_why_unreachable(exc)) from exc
        try:
            capabilities = await collector.capabilities()
        except Exception as exc:  # the node is still usable; the next poll refreshes capabilities
            logger.warning("Could not read collector capabilities for %s: %s", hostname, exc)
            capabilities = None

        # `os_type` is a platform family constrained to linux/windows in the node
        # registry. Preserve the distro name in the agent's os_release telemetry.
        os_release = info.get("os_release") if isinstance(info.get("os_release"), dict) else {}
        reported_platform = str(info.get("os") or "").lower()
        if "windows" in reported_platform:
            os_type = "windows"
        elif "linux" in reported_platform or os_release:
            os_type = "linux"
        elif os_type not in {"linux", "windows"}:
            os_type = "linux"

        machine_id = str(info.get("machine_id", "")).strip().lower() or None

        # 1. First look up by persistent machine_id if available
        existing = None
        if machine_id:
            stmt = select(MonitoredNode).where(MonitoredNode.machine_id == machine_id)
            existing = (await session.execute(stmt)).scalar_one_or_none()

        # 2. Fall back to hostname, but never onto a record that belongs to a different machine
        if not existing:
            stmt = select(MonitoredNode).where(MonitoredNode.hostname == hostname)
            if machine_id:
                stmt = stmt.where(MonitoredNode.machine_id.is_(None))
            existing = (await session.execute(stmt.order_by(MonitoredNode.id).limit(1))).scalar_one_or_none()

        if existing:
            refusal = _enroll_refusal(existing, collector_url, agent_token) if enroll_only else None
            if refusal:
                raise EnrollmentDenied(refusal)
            existing.agent_token = agent_token  # the key that just worked

            if machine_id and not existing.machine_id:
                existing.machine_id = machine_id
            existing.hostname = hostname  # Update to new hostname if machine was renamed
            existing.collector_url = collector_url
            if capabilities is not None:
                existing.capabilities = capabilities
            existing.os_type = os_type
            existing.active = True
            existing.last_seen_at = datetime.now(timezone.utc)
            await session.commit()
            await session.refresh(existing)
            return existing

        node = MonitoredNode(
            hostname=hostname,
            machine_id=machine_id,
            collector_url=collector_url,
            agent_token=agent_token,
            capabilities=capabilities,
            os_type=os_type,
            active=True,
            context_count=None,
            alert_count=None,
        )
        session.add(node)
        await session.commit()
        await session.refresh(node)
        return node

    @staticmethod
    async def list_nodes(session: AsyncSession, active_only: bool = True) -> List[MonitoredNode]:
        stmt = select(MonitoredNode)
        if active_only:
            stmt = stmt.where(MonitoredNode.active == True)
        stmt = stmt.order_by(MonitoredNode.hostname)
        result = await session.execute(stmt)
        nodes = list(result.scalars().all())

        # Efficiently calculate active alerts for all returned nodes
        if nodes:
            node_ids = [n.id for n in nodes]
            latest_transitions = (
                select(
                    AlertEvent.id.label("event_id"),
                    AlertEvent.node_id.label("node_id"),
                    AlertEvent.status.label("status"),
                    func.row_number()
                    .over(
                        partition_by=(
                            AlertEvent.node_id,
                            AlertEvent.alert_name,
                            AlertEvent.chart,
                        ),
                        order_by=(AlertEvent.received_at.desc(), AlertEvent.id.desc()),
                    )
                    .label("transition_rank"),
                )
                .where(AlertEvent.node_id.in_(node_ids))
                .subquery()
            )
            count_stmt = (
                select(
                    latest_transitions.c.node_id,
                    func.count().label("cnt"),
                )
                .where(
                    latest_transitions.c.transition_rank == 1,
                    latest_transitions.c.status.in_(["WARNING", "CRITICAL"]),
                )
                .group_by(latest_transitions.c.node_id)
            )
            counts_map = dict((await session.execute(count_stmt)).all())
            for n in nodes:
                cnt = counts_map.get(n.id, 0)
                n.active_alerts_count = cnt
                n._active_alerts_count = cnt

        return nodes

    @staticmethod
    async def get_node(node_id: int, session: AsyncSession) -> Optional[MonitoredNode]:
        stmt = select(MonitoredNode).where(MonitoredNode.id == node_id)
        result = await session.execute(stmt)
        return result.scalar_one_or_none()

    @staticmethod
    async def deactivate_node(node_id: int, session: AsyncSession) -> bool:
        stmt = (
            update(MonitoredNode)
            .where(MonitoredNode.id == node_id)
            .values(active=False)
        )
        result = await session.execute(stmt)
        await session.commit()
        return result.rowcount > 0
