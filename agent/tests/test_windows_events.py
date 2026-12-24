"""Windows event logs, from XML in the shape `wevtutil qe ... /f:RenderedXml /uni:true /e:Events` writes."""
import json
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import agent_config  # noqa: E402
from collectors import logs  # noqa: E402
from collectors import windows_events as events  # noqa: E402

BASE = datetime(2026, 6, 1, 10, 0, 0, tzinfo=timezone.utc).timestamp()  # in the past whenever the tests run
SYSMON = "Microsoft-Windows-Sysmon/Operational"


def _stamp(epoch):
    return datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f0Z")


def event(channel="System", number=7045, record=1, at=BASE, level=4, message="A service was installed in the system.",
          data=(("ServiceName", "Updater"), ("ImagePath", r"C:\x.exe")), provider="Service Control Manager"):
    fields = "".join(f"<Data Name='{name}'>{value}</Data>" for name, value in data)
    rendering = f"<RenderingInfo Culture='en-US'><Message>{message}</Message></RenderingInfo>" if message else ""
    return ("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>"
            f"<Provider Name='{provider}'/><EventID Qualifiers='16384'>{number}</EventID><Level>{level}</Level>"
            f"<TimeCreated SystemTime='{_stamp(at)}'/><EventRecordID>{record}</EventRecordID>"
            f"<Execution ProcessID='1352' ThreadID='1'/><Channel>{channel}</Channel><Computer>HOST</Computer></System>"
            f"<EventData>{fields}</EventData>{rendering}</Event>")


def _record(xml):
    return int(re.search(r"<EventRecordID>(\d+)<", xml).group(1))


class FakeWevtutil:
    """`channels` is {name: [(epoch, xml)]}. A name in `denied` exits 5; one in `broken` times out."""

    def __init__(self, channels, denied=(), broken=(), installed=()):
        self.channels, self.denied, self.broken, self.installed = channels, set(denied), set(broken), set(installed)
        self.calls = []

    def __call__(self, argv, **kwargs):
        assert isinstance(argv, list) and kwargs.get("timeout") and not kwargs.get("shell")
        verb, channel = argv[1], argv[2]
        if verb == "gl":
            return subprocess.CompletedProcess(argv, 0 if channel in self.installed else 15007, b"", b"")
        options = dict(item.split(":", 1) for item in argv[3:])
        self.calls.append((channel, options))
        if channel in self.broken:
            raise subprocess.TimeoutExpired(argv, kwargs["timeout"])
        if channel in self.denied:
            return subprocess.CompletedProcess(argv, 5, b"", "Access is denied.".encode("utf-16"))
        query, found = options["/q"], list(self.channels.get(channel, []))  # in record order, as wevtutil answers
        if "@SystemTime>='" in query:
            since = datetime.fromisoformat(query.split("@SystemTime>='")[1].split("'")[0].replace("Z", "+00:00")).timestamp()
            found = [(at, xml) for at, xml in found if at >= since]
        if "EventRecordID>" in query:
            after = int(re.search(r"EventRecordID>(\d+)", query).group(1))
            found = [(at, xml) for at, xml in found if _record(xml) > after]
        if options["/rd"] == "true":
            found = found[::-1]
        found = [xml for _, xml in found][:int(options["/c"])]
        return subprocess.CompletedProcess(argv, 0, ("<Events>\r\n" + "".join(found) + "</Events>\r\n").encode("utf-16"), b"")


@pytest.fixture(autouse=True)
def _fresh(monkeypatch):
    monkeypatch.setattr(agent_config, "WINDOWS", True)
    events.reset()
    yield
    events.reset()


def _wevtutil(monkeypatch, **options):
    fake = FakeWevtutil(**options)
    monkeypatch.setattr(events.subprocess, "run", fake)
    return fake


def _read(since=BASE - 60, limit=5000):
    return logs.collect_logs(since, limit)


@pytest.mark.parametrize("channel,number,level,severity", [
    ("Security", 1102, 4, "warning"), ("System", 104, 4, "warning"), ("Security", 4625, 0, "warning"),
    ("System", 7045, 4, "notice"), ("Security", 4720, 0, "notice"), ("Security", 4732, 0, "notice"),
    ("Security", 4698, 0, "notice"), ("Application", 1000, 2, "error"), ("System", 41, 1, "critical"),
])
def test_every_watched_event_starts_with_its_channel_and_number(monkeypatch, channel, number, level, severity):
    _wevtutil(monkeypatch, channels={channel: [(BASE, event(channel, number, level=level))]})
    (found,) = _read()["data"]["events"]
    assert found["message"].startswith(f"[{channel}/{number}] ") and found["severity"] == severity


def test_an_event_has_the_same_shape_as_a_linux_one(monkeypatch):
    _wevtutil(monkeypatch, channels={"System": [(BASE, event(message="A service was installed.&#13;&#10;&#13;&#10;Name:  x"))]})
    reply = _read()
    assert reply["status"] == "available"
    (found,) = reply["data"]["events"]
    assert set(found) == {"event_id", "timestamp", "timestamp_epoch", "source", "severity", "service", "pid", "message",
                          "fields", "parser"}
    assert len(found["event_id"]) == 64 and found["timestamp_epoch"] == BASE and found["source"] == "System"
    assert found["service"] == "Service Control Manager" and found["pid"] == 1352 and found["parser"] == "windows-eventlog"
    assert found["message"] == "[System/7045] A service was installed. Name: x"
    assert found["fields"]["ServiceName"] == "Updater" and found["fields"]["record_id"] == 1
    assert reply["data"]["next_since"] == BASE and reply["data"]["has_more"] is False


def test_the_queries_ask_only_for_what_is_wanted(monkeypatch):
    fake = _wevtutil(monkeypatch, channels={})
    _read()
    queries = {channel: options["/q"] for channel, options in fake.calls}
    assert set(queries) == {"Security", "System", "Application"}  # Sysmon is not installed, so it is not asked
    # Every level, information included: a Linux host sends its info lines too.
    assert queries["System"].startswith("*[System[TimeCreated[") and queries["Application"].startswith("*[System[TimeCreated[")
    assert "EventID=1102 or EventID=4625 or EventID=4720 or EventID=4732 or EventID=4698" in queries["Security"]
    assert "Level" not in queries["Security"]
    assert all(options["/uni"] == "true" and options["/f"] == "RenderedXml" and options["/rd"] == "false"
               and 0 < int(options["/c"]) <= 500 for _, options in fake.calls)


def test_log_min_priority_narrows_the_levels_as_it_does_on_linux(monkeypatch):
    monkeypatch.setattr(agent_config, "LOG_MIN_PRIORITY", 4)
    fake = _wevtutil(monkeypatch, channels={})
    _read()
    queries = {channel: options["/q"] for channel, options in fake.calls}
    assert "(Level=1 or Level=2 or Level=3 or EventID=104 or EventID=7045) and TimeCreated" in queries["System"]
    assert "(Level=1 or Level=2 or Level=3) and TimeCreated" in queries["Application"]
    assert "EventID=4625" in queries["Security"] and "Level" not in queries["Security"]


def test_an_information_event_is_sent_as_info(monkeypatch):
    _wevtutil(monkeypatch, channels={"Application": [(BASE, event("Application", 1, level=4))],
                                     "System": [(BASE, event("System", 2, level=0))]})
    assert [item["severity"] for item in _read()["data"]["events"]] == ["info", "info"]


def test_a_channel_that_fails_is_said_in_the_service_log_once(monkeypatch, capsys):
    fake = _wevtutil(monkeypatch, channels={}, broken=["System"])
    _read()
    _read()
    assert capsys.readouterr().out.count("System: did not answer") == 1
    fake.broken.clear()
    _read()
    assert "event logs: all readable" in capsys.readouterr().out


def test_sysmon_is_read_only_where_it_is_installed(monkeypatch):
    fake = _wevtutil(monkeypatch, installed=[SYSMON], channels={SYSMON: [(BASE, event(SYSMON, 1, provider="Sysmon"))]})
    (found,) = _read()["data"]["events"]
    assert found["message"].startswith("[Sysmon/1] ") and SYSMON in [channel for channel, _ in fake.calls]


def test_an_event_without_a_rendered_message_shows_its_data(monkeypatch):
    _wevtutil(monkeypatch, channels={"System": [(BASE, event(message=None))]})
    assert _read()["data"]["events"][0]["message"] == r"[System/7045] ServiceName=Updater ImagePath=C:\x.exe"


def test_secrets_are_redacted_in_the_message_and_the_fields(monkeypatch):
    _wevtutil(monkeypatch, channels={"Security": [(BASE, event(
        "Security", 4698, message="Task made: tool.exe --password=hunter2",
        data=(("TaskContent", "tool.exe --password=hunter2"), ("Password", "hunter2"))))]})
    (found,) = _read()["data"]["events"]
    assert "hunter2" not in found["message"] + str(found["fields"])


def test_a_channel_we_may_not_read_does_not_hide_the_others(monkeypatch):
    _wevtutil(monkeypatch, channels={"System": [(BASE, event())]}, denied=["Security"])
    reply = _read()
    assert reply["status"] == "available" and len(reply["data"]["events"]) == 1
    assert reply["data"]["reason"] == "Security: not readable by this account"


def test_nothing_readable_is_said_as_denied_not_as_no_events(monkeypatch):
    _wevtutil(monkeypatch, channels={}, denied=["Security", "System", "Application"])
    assert _read()["status"] == "permission_denied"


def test_a_doctype_is_never_parsed(monkeypatch):
    hostile = '<!DOCTYPE x [<!ENTITY a "aaaa">]>' + event()
    _wevtutil(monkeypatch, channels={"System": [(BASE, hostile)], "Application": [(BASE, event("Application", 9, level=2))]})
    reply = _read()
    assert [item["source"] for item in reply["data"]["events"]] == ["Application"]
    assert "System" in reply["data"]["reason"]


def test_an_oversized_event_still_says_that_it_happened_without_its_content(monkeypatch):
    big = event("Security", 4698, record=7, data=(("TaskContent", "A" * 400_000),), message=None)
    _wevtutil(monkeypatch, channels={"Security": [(BASE, big)]})
    (found,) = _read()["data"]["events"]
    assert found["message"] == "[Security/4698] event too large, details not read"
    assert found["fields"] == {"channel": "Security", "event_code": 4698, "record_id": 7}


def test_one_malformed_event_does_not_lose_the_rest_and_control_characters_are_dropped(monkeypatch):
    bad = event(record=1).replace("</Level>", "</Lvl>")
    odd = event(record=2, message="bad\x01byte")
    _wevtutil(monkeypatch, channels={"System": [(BASE, bad), (BASE + 1, odd)]})
    (found,) = _read()["data"]["events"]
    assert found["message"] == "[System/7045] badbyte"


def test_long_text_and_many_fields_are_capped(monkeypatch):
    many = tuple((f"f{i}", "v" * 1500) for i in range(100))  # long, but under the size at which nothing is read
    _wevtutil(monkeypatch, channels={"System": [(BASE, event(data=many, message="m" * 40_000))]})
    (found,) = _read()["data"]["events"]
    assert len(found["message"]) == 16_384 and len(found["fields"]) <= 45
    assert max(len(str(value)) for value in found["fields"].values()) <= 1024


def test_a_backlog_in_one_channel_is_not_skipped_because_another_is_newer(monkeypatch):
    system = [(BASE + i, event(record=i, at=BASE + i)) for i in range(1200)]
    security = [(BASE + 5000, event("Security", 4720, record=1, at=BASE + 5000))]
    _wevtutil(monkeypatch, channels={"System": system, "Security": security})
    seen, since = set(), BASE - 1
    for _ in range(6):  # the sender's loop: ask again from the newest line it has
        data = _read(since)["data"]
        seen.update(item["event_id"] for item in data["events"])
        since = max(since, data["next_since"])
        if not data["has_more"]:
            break
    assert len(seen) == 1201 and data["has_more"] is False


def test_a_small_limit_leaves_the_rest_for_later_without_losing_any(monkeypatch):
    system = [(BASE + i, event(record=i, at=BASE + i)) for i in range(30)]
    security = [(BASE + 15.5, event("Security", 4720, record=1, at=BASE + 15.5))]
    _wevtutil(monkeypatch, channels={"System": system, "Security": security})
    seen, since = set(), BASE - 1
    for _ in range(10):
        data = _read(since, 10)["data"]
        assert len(data["events"]) <= 10
        seen.update(item["event_id"] for item in data["events"])
        since = max(since, data["next_since"])
        if not data["has_more"]:
            break
    assert len(seen) == 31


def test_one_reply_stays_under_the_masters_batch_limit_and_loses_nothing(monkeypatch):
    system = [(BASE + i, event(record=i, at=BASE + i, message="m" * 16_000)) for i in range(400)]
    _wevtutil(monkeypatch, channels={"System": system})
    seen, since = set(), BASE - 1
    for _ in range(10):
        data = _read(since)["data"]
        assert len(json.dumps(data["events"])) < 5 * 1024 * 1024  # the master refuses a batch over 8 MiB
        seen.update(item["event_id"] for item in data["events"])
        since = max(since, data["next_since"])
        if not data["has_more"]:
            break
    assert len(seen) == 400


def test_a_channel_that_timed_out_is_read_from_where_it_was_next_time(monkeypatch):
    fake = _wevtutil(monkeypatch, channels={"System": [(BASE, event())], "Application": [(BASE + 100, event("Application", 9, level=2, at=BASE + 100))]},
                     broken=["System"])
    first = _read()["data"]
    assert first["next_since"] == BASE + 100 and len(first["events"]) == 1
    fake.broken.clear()
    second = _read(first["next_since"])["data"]
    assert "System" in {item["source"] for item in second["events"]}


def test_an_event_dated_in_the_future_does_not_move_the_cursor_past_now(monkeypatch):
    import time
    ahead = time.time() + 86_400
    _wevtutil(monkeypatch, channels={"System": [(ahead, event(at=ahead))]})
    first, second = _read()["data"], _read()["data"]
    assert first["next_since"] <= time.time()
    assert first["events"][0]["event_id"] == second["events"][0]["event_id"]  # read twice, stored once


def test_the_log_capability_names_the_channels_that_can_be_read(monkeypatch):
    _wevtutil(monkeypatch, channels={}, denied=["Security"])
    assert events.capability() == {"status": "available", "sources": ["System", "Application"],
                                   "reason": "Security: not readable by this account"}


# --- what the record numbers are for ----------------------------------------------------------------------------------

def _records(data):
    return [item["fields"]["record_id"] for item in data["events"]]


def _drain(since=BASE - 1, rounds=8):
    seen = []
    for _ in range(rounds):
        data = _read(since)["data"]
        seen += _records(data)
        since = max(since, data["next_since"])
        if not data["has_more"]:
            break
    return seen


def test_an_event_logged_while_another_channel_was_read_is_not_lost(monkeypatch):
    security = [(BASE, event("Security", 4720, record=1))]
    _wevtutil(monkeypatch, channels={"Security": security, "Application": [(BASE + 100, event("Application", 9, level=2, at=BASE + 100))]})
    first = _read()["data"]
    security.append((BASE + 50, event("Security", 4720, record=2, at=BASE + 50)))  # older than the newest line sent
    assert _records(_read(first["next_since"])["data"]) == [2]


def test_a_clock_set_back_does_not_hide_new_events(monkeypatch):
    system = [(BASE + 1000, event(record=1, at=BASE + 1000))]
    _wevtutil(monkeypatch, channels={"System": system})
    first = _read()["data"]
    system.append((BASE, event(record=2, at=BASE)))
    assert _records(_read(first["next_since"])["data"]) == [2]


def test_a_burst_within_one_millisecond_is_delivered_whole(monkeypatch):
    _wevtutil(monkeypatch, channels={"System": [(BASE, event(record=i)) for i in range(1, 701)]})
    assert sorted(_drain()) == list(range(1, 701))


def test_a_cleared_log_is_read_from_its_start(monkeypatch):
    channels = {"System": [(BASE + i, event(record=i, at=BASE + i)) for i in (40, 41)]}
    _wevtutil(monkeypatch, channels=channels)
    first = _read()["data"]
    channels["System"] = [(BASE + 60, event(number=104, record=1, at=BASE + 60))]  # record numbers start again
    second = _read(first["next_since"])["data"]
    assert _records(second) == [1] and second["events"][0]["fields"]["event_code"] == 104


def test_a_channel_too_slow_to_answer_is_asked_for_less(monkeypatch):
    fake = _wevtutil(monkeypatch, channels={}, broken=["System"])
    _read()
    _read()
    assert [int(options["/c"]) for channel, options in fake.calls if channel == "System"] == [500, 250]


def test_a_full_page_of_unreadable_events_does_not_stall_the_channel(monkeypatch):
    bad = [(BASE + i, event(record=i, at=BASE + i).replace("</Level>", "</Lvl>")) for i in range(1, 501)]
    _wevtutil(monkeypatch, channels={"System": [*bad, (BASE + 600, event(record=501, at=BASE + 600))]})
    assert _drain() == [501]


def test_the_first_read_reaches_back_a_little_in_case_of_a_restart(monkeypatch):
    _wevtutil(monkeypatch, channels={"System": [(BASE - 30, event(record=1, at=BASE - 30))]})
    assert _records(_read(BASE)["data"]) == [1]
