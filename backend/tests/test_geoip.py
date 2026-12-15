"""Country and network owner of public addresses, from local MaxMind files; off until an account key is set."""
import io
import tarfile

import pytest

pytest.importorskip("maxminddb")

from core.config import settings
from services import geoip
from tests.test_pcap_forensics import _client, _read_auth, _seed_run
from tests.test_pcap_pipeline import build_custom_udp_packet, make_custom_pcap
from workers.pcap_pipeline import pcap_analysis_parse_capture


class _Db:
    def __init__(self, records): self.records = records
    def get(self, ip): return self.records.get(ip)


@pytest.fixture
def databases(monkeypatch):
    monkeypatch.setattr(settings, "GEOIP_ACCOUNT_ID", "1")
    monkeypatch.setattr(settings, "GEOIP_LICENSE_KEY", "k" * 16)
    readers = {
        geoip.COUNTRY: _Db({"8.8.8.8": {"country": {"iso_code": "US"}}, "1.1.1.1": {"registered_country": {"iso_code": "AU"}}}),
        geoip.ASN: _Db({"8.8.8.8": {"autonomous_system_number": 15169, "autonomous_system_organization": "GOOGLE"}}),
    }
    monkeypatch.setattr(geoip, "_reader", lambda edition: readers[edition])
    return readers


def test_a_public_address_gets_its_country_and_network(databases):
    assert geoip.lookup("8.8.8.8") == "US · AS15169 GOOGLE"
    assert geoip.lookup("1.1.1.1") == "AU"  # the country is enough when the network is not listed
    assert geoip.lookup("8.8.4.4") is None  # not in the files


@pytest.mark.parametrize("address", ["10.0.0.5", "192.168.1.1", "127.0.0.1", "169.254.1.1", "::1", "not an address", "", None])
def test_private_special_and_invalid_addresses_are_never_looked_up(databases, address):
    assert geoip.lookup(address) is None


def test_nothing_is_added_while_the_account_key_is_unset(monkeypatch):
    monkeypatch.setattr(settings, "GEOIP_ACCOUNT_ID", "")
    rows = [{"client_ip": "8.8.8.8", "server_ip": "1.1.1.1"}]
    assert geoip.annotate(rows) == [{"client_ip": "8.8.8.8", "server_ip": "1.1.1.1"}]
    assert geoip.refresh() == "disabled"


def test_a_bad_download_keeps_the_file_we_already_have(databases, tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "PCAP_STORAGE_DIR", tmp_path)
    good = geoip.db_file(geoip.COUNTRY)
    good.parent.mkdir(parents=True)
    good.write_bytes(b"the last good copy")
    monkeypatch.setattr("services.geoip.time.time", lambda: good.stat().st_mtime + 3 * 24 * 3600)  # older than a day: due
    archive = io.BytesIO()
    with tarfile.open(fileobj=archive, mode="w:gz") as tar:
        payload = b"this is not a database"
        info = tarfile.TarInfo("GeoLite2-Country_1/GeoLite2-Country.mmdb"); info.size = len(payload)
        tar.addfile(info, io.BytesIO(payload))
    monkeypatch.setattr(geoip, "_download", lambda edition: archive.getvalue())
    assert geoip.refresh() == "failed"
    assert good.read_bytes() == b"the last good copy" and not list(good.parent.glob("*.partial"))


def test_the_key_goes_to_maxmind_and_not_to_the_file_host(databases, monkeypatch):
    seen = []

    class FakeClient:
        def __init__(self, **_): pass
        def __enter__(self): return self
        def __exit__(self, *_): return False
        def get(self, url, auth=None):
            seen.append(("get", url, auth))
            return type("R", (), {"is_redirect": True, "headers": {"location": "https://files.example.test/db.tar.gz"}, "status_code": 302})()
        def stream(self, method, url):
            seen.append(("stream", url, None))
            return type("S", (), {"__enter__": lambda s: type("F", (), {"status_code": 200, "iter_bytes": lambda s: iter([b"x"])})(), "__exit__": lambda s, *a: False})()

    monkeypatch.setattr(geoip.httpx, "Client", FakeClient)
    assert geoip._download(geoip.ASN) == b"x"
    assert [s[2] is not None for s in seen] == [True, False] and seen[1][1].startswith("https://files.example.test")


@pytest.mark.asyncio
async def test_the_connections_list_carries_the_places_of_public_servers(tmp_path, monkeypatch, databases):
    packet = build_custom_udp_packet("192.168.5.10", "8.8.8.8", 40000, 53, b"x" * 20)
    evidence_id, inv_id, run_id = _seed_run(tmp_path, monkeypatch, make_custom_pcap([packet]))
    pcap_analysis_parse_capture(evidence_id, run_id=run_id)
    async with _client(**_read_auth(monkeypatch)) as client:
        items = (await client.get(f"/api/v1/investigations/{inv_id}/analysis/{run_id}/connections", params={"include_internal": True})).json()["items"]
    assert [(i["client_geo"], i["server_geo"]) for i in items] == [(None, "US · AS15169 GOOGLE")]
