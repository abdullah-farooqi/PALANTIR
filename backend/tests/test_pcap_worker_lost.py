"""A worker killed mid-analysis (OOM, SIGKILL) must fail the run, not requeue it forever."""

from unittest.mock import Mock

from billiard.einfo import ExceptionInfo
from billiard.exceptions import WorkerLostError
from celery.worker.request import Request
from kombu.message import Message
from kombu.utils.json import dumps
from sqlalchemy import select

from core.database import get_sync_session
from models.pcap_analysis import PcapAnalysisRuns
from tests.test_pcap_forensics import _seed_run
from tests.test_pcap_pipeline import make_custom_pcap
from workers import maintenance_tasks
from workers.celery_app import celery_app
from workers.pcap_pipeline import handle_chain_failure

_TASK = "workers.pcap_pipeline.pcap_analysis_parse_capture"


def _lose_worker(run_id: str, evidence_id: int) -> tuple[Mock, Mock]:
    """Hand Celery's own request handler the error a SIGKILLed pool child produces."""
    errback = handle_chain_failure.s(run_id=run_id, evidence_id=evidence_id)
    headers, properties, body, _ = celery_app.amqp.as_task_v2(
        "lost-task", _TASK, args=[{}], kwargs={"run_id": run_id}, errbacks=[dict(errback)],
    )
    message = Message(
        body=dumps(body), headers=headers, content_type="application/json", content_encoding="utf-8",
        properties=properties, delivery_info={"exchange": "", "routing_key": "pcap_analysis"}, channel=Mock(),
    )
    on_ack, on_reject = Mock(), Mock()
    request = Request(message, app=celery_app, task=celery_app.tasks[_TASK], on_ack=on_ack, on_reject=on_reject)
    try:
        raise WorkerLostError("Worker exited prematurely: signal 9 (SIGKILL) Job: 3.")
    except WorkerLostError:
        request.on_failure(ExceptionInfo())
    return on_ack, on_reject


def _run(run_id):
    with get_sync_session() as session:
        return session.execute(select(PcapAnalysisRuns).where(PcapAnalysisRuns.run_id == run_id)).scalar_one()


def test_a_killed_worker_rolls_the_run_back_and_retries_at_most_twice(tmp_path, monkeypatch):
    started = []
    monkeypatch.setattr(maintenance_tasks, "start_pcap_analysis", lambda ev, **kw: started.append(ev))
    ev_id, inv_id, run_id = _seed_run(tmp_path, monkeypatch, make_custom_pcap([]), status="running")

    on_ack, on_reject = _lose_worker(run_id, ev_id)

    assert on_ack.called and not on_reject.called  # acknowledged, never put back on the queue
    run = _run(run_id)
    assert (run.status, run.exit_code) == ("rolled_back", "137 (SIGKILL / OOM)")
    assert started == [ev_id]

    # Two more crashes of the same capture: the second is the last automatic retry.
    for number in (1, 2):
        again = f"{run_id[:28]}{number:04d}"
        with get_sync_session() as session:
            session.add(PcapAnalysisRuns(run_id=again, evidence_id=ev_id, investigation_id=inv_id,
                                         node_id=run.node_id, status="running"))
            session.commit()
        _lose_worker(again, ev_id)
    assert started == [ev_id, ev_id]


def test_workers_reserve_one_task_and_recycle_on_memory():
    conf = celery_app.conf
    assert conf.task_reject_on_worker_lost is False
    assert conf.worker_prefetch_multiplier == 1
    assert conf.worker_max_memory_per_child
    assert conf.beat_schedule["collect-anomaly-5min"]["options"]["expires"] < 300
