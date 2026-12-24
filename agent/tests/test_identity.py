import json
import sys
from pathlib import Path

import httpx
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import agent_config  # noqa: E402
from collectors import identity, system  # noqa: E402

AZURE_TAG = "7783-7084-3265-9085-8269-3286-77"

# DMI labels as the hypervisors really write them. [I] taken from public documentation, not from a live instance.
DMI = {
    "aws-nitro": {"sys_vendor": "Amazon EC2", "product_name": "m5.large", "bios_vendor": "Amazon EC2"},
    # Measured on a real Amazon Linux 2023 t3.micro (2026-12-22): type and instance id sit in the labels.
    "aws-nitro-real": {"sys_vendor": "Amazon EC2", "product_name": "t3.micro", "bios_vendor": "Amazon EC2",
                       "board_asset_tag": "i-038574e8797ac9456", "chassis_asset_tag": "Amazon EC2"},
    "aws-xen": {"sys_vendor": "Xen", "bios_vendor": "Xen", "product_version": "4.11.amazon"},
    "gcp": {"sys_vendor": "Google", "product_name": "Google Compute Engine"},
    "azure": {"sys_vendor": "Microsoft Corporation", "product_name": "Virtual Machine", "chassis_asset_tag": AZURE_TAG},
    "oracle": {"sys_vendor": "QEMU", "chassis_asset_tag": "OracleCloud.com"},
    "digitalocean": {"sys_vendor": "DigitalOcean", "product_name": "Droplet"},
    "hyperv-not-azure": {"sys_vendor": "Microsoft Corporation", "product_name": "Virtual Machine", "chassis_asset_tag": "None"},
    "virtualbox": {"sys_vendor": "innotek GmbH", "product_name": "VirtualBox"},
    "laptop": {"sys_vendor": "LENOVO", "product_name": "21HD"},
}


@pytest.fixture(autouse=True)
def fresh_identity(monkeypatch, tmp_path):
    monkeypatch.setattr(agent_config, "HOST_SYS", tmp_path / "sys")
    monkeypatch.setattr(agent_config, "CLOUD_METADATA_ENABLED", True)
    identity.reset()
    yield
    identity.reset()


def _write_dmi(tmp_path, fields):
    folder = tmp_path / "sys/class/dmi/id"
    folder.mkdir(parents=True, exist_ok=True)
    for name, value in fields.items():
        (folder / name).write_text(value + "\n")


class Metadata:
    """A fake link-local metadata service that records every request it receives."""

    def __init__(self, handler):
        self.seen = []
        self._handler = handler

    def client(self):
        def record(request: httpx.Request) -> httpx.Response:
            self.seen.append((request.method, request.url.host, request.url.path, dict(request.headers)))
            return self._handler(request)
        return httpx.Client(transport=httpx.MockTransport(record), timeout=1.0, trust_env=False)


def _aws(request):
    if request.method == "PUT":
        return httpx.Response(200, text="token-123")
    assert request.headers["x-aws-ec2-metadata-token"] == "token-123"
    return httpx.Response(200, json={
        "instanceId": "i-0abc", "instanceType": "m5.large", "region": "eu-west-1", "availabilityZone": "eu-west-1b",
        "accountId": "123456789012", "privateIp": "10.0.0.7", "imageId": "ami-1",
    })


def _gcp(request):
    assert request.headers["metadata-flavor"] == "Google"
    return httpx.Response(200, text={
        "/computeMetadata/v1/instance/id": "5551212",
        "/computeMetadata/v1/instance/machine-type": "projects/998877/machineTypes/e2-medium",
        "/computeMetadata/v1/instance/zone": "projects/998877/zones/us-central1-a",
    }[request.url.path])


def _azure(request):
    assert request.headers["metadata"] == "true"
    return httpx.Response(200, json={
        "vmId": "vm-77", "vmSize": "Standard_D2s_v3", "location": "westeurope", "zone": "2",
        "subscriptionId": "sub-secret", "osProfile": {"adminUsername": "someone"},
    })


@pytest.mark.parametrize("label, provider", [
    ("aws-nitro", "aws"), ("aws-xen", "aws"), ("gcp", "gcp"), ("azure", "azure"), ("oracle", "oracle"),
    ("digitalocean", "digitalocean"), ("hyperv-not-azure", None), ("virtualbox", None), ("laptop", None),
])
def test_the_hardware_labels_name_the_cloud(tmp_path, label, provider):
    _write_dmi(tmp_path, DMI[label])

    assert identity.detect_provider(identity.read_dmi())[0] == provider


def test_a_host_without_hardware_labels_is_not_a_cloud_instance():
    assert identity.detect_provider(identity.read_dmi()) == (None, None)


def test_a_host_that_is_not_in_a_cloud_never_contacts_the_metadata_address(tmp_path):
    _write_dmi(tmp_path, DMI["laptop"])
    service = Metadata(lambda request: httpx.Response(500))

    identity.refresh(client=service.client())

    assert service.seen == []
    assert identity.snapshot()["metadata_status"] == "not_applicable"
    assert identity.snapshot()["provider"] is None


def test_aws_is_read_with_the_token_flow_and_only_the_wanted_fields(tmp_path):
    _write_dmi(tmp_path, DMI["aws-nitro"])
    service = Metadata(_aws)

    identity.refresh(client=service.client())

    cloud = identity.snapshot()
    assert cloud["provider"] == "aws" and cloud["metadata_status"] == "available"
    assert cloud["metadata"] == {"instance_id": "i-0abc", "instance_type": "m5.large", "region": "eu-west-1", "zone": "eu-west-1b"}
    assert "123456789012" not in json.dumps(cloud) and "10.0.0.7" not in json.dumps(cloud)
    assert [(method, path) for method, _host, path, _headers in service.seen] == [
        ("PUT", "/latest/api/token"), ("GET", "/latest/dynamic/instance-identity/document"),
    ]


def test_gcp_gives_instance_type_zone_and_region_without_the_project_number(tmp_path):
    _write_dmi(tmp_path, DMI["gcp"])

    identity.refresh(client=Metadata(_gcp).client())

    cloud = identity.snapshot()
    assert cloud["metadata"] == {"instance_id": "5551212", "instance_type": "e2-medium", "region": "us-central1", "zone": "us-central1-a"}
    assert "998877" not in json.dumps(cloud)


def test_azure_gives_only_the_compute_basics_not_the_subscription_or_admin_name(tmp_path):
    _write_dmi(tmp_path, DMI["azure"])
    service = Metadata(_azure)

    identity.refresh(client=service.client())

    cloud = identity.snapshot()
    assert cloud["metadata"] == {"instance_id": "vm-77", "instance_type": "Standard_D2s_v3", "region": "westeurope", "zone": "2"}
    assert "sub-secret" not in json.dumps(cloud) and "someone" not in json.dumps(cloud)
    assert [path for _method, _host, path, _headers in service.seen] == ["/metadata/instance/compute"]


def test_a_provider_known_only_by_its_labels_reports_that_and_makes_no_request(tmp_path):
    _write_dmi(tmp_path, DMI["digitalocean"])
    service = Metadata(lambda request: httpx.Response(500))

    identity.refresh(client=service.client())

    assert service.seen == []
    assert identity.snapshot()["provider"] == "digitalocean"
    assert identity.snapshot()["metadata_status"] == "dmi_only"


@pytest.mark.parametrize("label, handler", [("aws-nitro", _aws), ("gcp", _gcp), ("azure", _azure)])
def test_every_request_goes_to_the_fixed_address_and_is_on_the_allowlist(tmp_path, label, handler):
    _write_dmi(tmp_path, DMI[label])
    service = Metadata(handler)

    identity.refresh(client=service.client())

    assert service.seen
    for method, host, path, _headers in service.seen:
        assert host == "169.254.169.254"
        assert (method, path) in identity._ALLOWED


@pytest.mark.parametrize("method, path", [
    ("GET", "/latest/meta-data/iam/security-credentials/"),
    ("GET", "/computeMetadata/v1/instance/service-accounts/default/token"),
    ("GET", "/metadata/identity/oauth2/token"),
    ("GET", "/latest/user-data"),
])
def test_credential_and_user_data_paths_are_refused_before_any_request_is_sent(method, path):
    service = Metadata(lambda request: httpx.Response(200, text="secret"))

    with pytest.raises(ValueError):
        identity._request(service.client(), method, path)

    assert service.seen == []


def test_an_answer_that_never_ends_is_cut_off_at_the_size_limit_not_read_to_the_end():
    pulled = []

    def endless():
        for number in range(1000):
            pulled.append(number)
            yield b"x" * 8192

    service = Metadata(lambda request: httpx.Response(200, content=endless()))

    with pytest.raises(ValueError):
        identity._request(service.client(), "GET", "/latest/dynamic/instance-identity/document")

    assert len(pulled) <= identity._MAX_BODY_BYTES // 8192 + 2  # stopped near the limit, not at 8 MB


def test_a_normal_answer_still_comes_back_whole():
    service = Metadata(lambda request: httpx.Response(200, json={"region": "ap-southeast-2"}))

    response = identity._request(service.client(), "GET", "/latest/dynamic/instance-identity/document")

    assert response.json() == {"region": "ap-southeast-2"}


def test_a_deeply_nested_answer_is_a_failed_read_not_an_unexpected_error(tmp_path):
    _write_dmi(tmp_path, DMI["aws-nitro"])
    nested = "[" * 30000 + "]" * 30000  # under the size limit, but deeper than Python will parse

    def handler(request):
        return httpx.Response(200, text="token-123") if request.method == "PUT" else httpx.Response(200, text=nested)

    identity.refresh(client=Metadata(handler).client())  # must not raise

    cloud = identity.snapshot()
    assert cloud["provider"] == "aws" and cloud["metadata_status"] == "unreachable"


def test_an_unreachable_service_is_reported_and_the_last_good_answer_is_kept(tmp_path):
    _write_dmi(tmp_path, DMI["aws-nitro"])
    identity.refresh(client=Metadata(_aws).client())

    def down(request):
        raise httpx.ConnectTimeout("no route")

    identity.refresh(client=Metadata(down).client())

    cloud = identity.snapshot()
    assert cloud["metadata_status"] == "unreachable"
    assert "ConnectTimeout" in cloud["metadata_error"]
    assert cloud["metadata"]["instance_id"] == "i-0abc"


def test_the_first_answer_before_any_probe_is_pending_not_a_failure(tmp_path):
    _write_dmi(tmp_path, DMI["aws-nitro"])

    cloud = identity.snapshot()

    assert cloud["provider"] == "aws" and cloud["metadata_status"] == "pending" and cloud["metadata"] is None


def test_odd_values_from_the_service_are_cut_to_a_safe_length(tmp_path):
    _write_dmi(tmp_path, DMI["aws-nitro"])
    long_value = "x" * 5000

    identity.refresh(client=Metadata(lambda request: httpx.Response(200, text="t") if request.method == "PUT" else httpx.Response(
        200, json={"instanceId": long_value, "instanceType": 5, "region": "r", "availabilityZone": "z"})).client())

    metadata = identity.snapshot()["metadata"]
    assert len(metadata["instance_id"]) == 100 and metadata["instance_type"] == "5"


def test_the_probe_client_ignores_proxy_settings_and_gives_up_after_a_second(monkeypatch):
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:9")
    monkeypatch.setenv("ALL_PROXY", "http://127.0.0.1:9")

    client = identity._new_client()

    assert client._mounts == {}
    assert client.timeout.connect == 1.0
    assert client.follow_redirects is False


def test_the_probe_can_be_switched_off(monkeypatch, tmp_path):
    _write_dmi(tmp_path, DMI["aws-nitro"])
    monkeypatch.setattr(agent_config, "CLOUD_METADATA_ENABLED", False)
    service = Metadata(_aws)

    identity.refresh(client=service.client())

    assert service.seen == []
    assert identity.snapshot()["metadata_status"] == "disabled"
    assert identity.start_background_refresh() is False


def test_the_system_category_carries_the_cloud_block(tmp_path):
    _write_dmi(tmp_path, DMI["gcp"])

    data = system.collect_system()["data"]

    assert data["cloud"]["provider"] == "gcp"
    assert data["cloud"]["metadata_status"] == "pending"


def test_a_successful_read_says_it_came_from_the_metadata_service(tmp_path):
    _write_dmi(tmp_path, DMI["aws-nitro"])

    identity.refresh(client=Metadata(_aws).client())

    assert identity.snapshot()["metadata_source"] == "metadata_service"


@pytest.mark.parametrize("failure", [
    lambda request: httpx.Response(403, text="refused"),
    lambda request: httpx.Response(405, text="no"),
    lambda request: (_ for _ in ()).throw(httpx.ReadTimeout("token answer lost")),  # a hop limit of 1 drops the token reply
])
def test_aws_reads_without_a_token_when_the_token_request_fails_in_a_way_that_leaves_the_service_reachable(tmp_path, failure):
    _write_dmi(tmp_path, DMI["aws-nitro"])

    def handler(request):
        if request.method == "PUT":
            return failure(request)
        assert "x-aws-ec2-metadata-token" not in request.headers
        return httpx.Response(200, json={"instanceId": "i-0abc", "instanceType": "m5.large", "region": "eu-west-1",
                                         "availabilityZone": "eu-west-1b", "accountId": "123456789012"})

    service = Metadata(handler)
    identity.refresh(client=service.client())

    cloud = identity.snapshot()
    assert cloud["metadata_status"] == "available" and cloud["metadata"]["region"] == "eu-west-1"
    assert [(method, path) for method, _host, path, _headers in service.seen] == [
        ("PUT", "/latest/api/token"), ("GET", "/latest/dynamic/instance-identity/document"),
    ]


def test_a_service_that_cannot_be_connected_to_is_not_asked_a_second_time(tmp_path):
    _write_dmi(tmp_path, DMI["aws-nitro-real"])
    attempts = []

    def blocked(request):
        attempts.append(request.method)
        raise httpx.ConnectTimeout("dropped by a firewall")

    identity.refresh(client=Metadata(blocked).client())

    assert attempts == ["PUT"]
    assert identity.snapshot()["metadata_status"] == "unreachable"


def test_with_the_service_blocked_aws_still_reports_type_and_id_from_the_hardware_labels(tmp_path):
    _write_dmi(tmp_path, DMI["aws-nitro-real"])

    identity.refresh(client=Metadata(lambda request: (_ for _ in ()).throw(httpx.ConnectTimeout("blocked"))).client())

    cloud = identity.snapshot()
    assert cloud["metadata_status"] == "unreachable"
    assert cloud["metadata_source"] == "dmi_labels"
    assert cloud["metadata"] == {"instance_id": "i-038574e8797ac9456", "instance_type": "t3.micro", "region": None, "zone": None}


def test_a_label_that_does_not_look_like_an_instance_id_or_type_is_not_reported(tmp_path):
    _write_dmi(tmp_path, {**DMI["aws-nitro-real"], "board_asset_tag": "not an id; rm -rf", "product_name": "weird name"})

    identity.refresh(client=Metadata(lambda request: httpx.Response(503)).client())

    assert identity.snapshot()["metadata"] is None


def test_old_xen_instances_have_no_such_labels_so_nothing_is_invented(tmp_path):
    _write_dmi(tmp_path, {**DMI["aws-xen"], "product_name": "HVM domU"})

    identity.refresh(client=Metadata(lambda request: httpx.Response(503)).client())

    assert identity.snapshot()["metadata"] is None


def test_an_earlier_answer_from_the_service_beats_the_labels(tmp_path):
    _write_dmi(tmp_path, DMI["aws-nitro-real"])
    identity.refresh(client=Metadata(_aws).client())  # region and zone known

    identity.refresh(client=Metadata(lambda request: httpx.Response(503)).client())

    cloud = identity.snapshot()
    assert cloud["metadata_source"] == "metadata_service" and cloud["metadata"]["region"] == "eu-west-1"
