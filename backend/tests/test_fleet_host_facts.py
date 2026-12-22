"""The fleet card passes a safe subset of the collector's host facts to the browser: only known keys, only plain
strings and booleans, cut to a short length. Anything else the collector sent (ids, errors, odd types) stays out."""
from api.v1.fleet import _host_facts


def _aws(**metadata):
    return {"cloud": {"provider": "aws", "metadata_status": "available", "metadata_source": "metadata_service",
                      "metadata": {"instance_id": "i-0abc", "instance_type": "t3.micro", "region": "ap-southeast-2",
                                   "zone": "ap-southeast-2b", **metadata}}}


def test_a_cloud_host_shows_provider_type_and_place():
    assert _host_facts(_aws())["cloud"] == {
        "provider": "aws", "instance_type": "t3.micro", "region": "ap-southeast-2", "zone": "ap-southeast-2b",
        "source": "metadata_service",
    }


def test_the_instance_id_is_not_sent_to_the_browser():
    assert "i-0abc" not in str(_host_facts(_aws()))


def test_a_host_outside_a_cloud_has_no_cloud_entry():
    for raw in ({"cloud": {"provider": None, "metadata_status": "not_applicable", "metadata": None}}, {"cloud": None}, {}):
        assert _host_facts(raw)["cloud"] is None


def test_a_cloud_known_only_from_hardware_labels_still_names_the_provider():
    facts = _host_facts({"cloud": {"provider": "oracle", "metadata_status": "dmi_only", "metadata": None}})

    assert facts["cloud"]["provider"] == "oracle" and facts["cloud"]["instance_type"] is None


def test_a_fallback_from_hardware_labels_has_no_region():
    labels = _aws(region=None, zone=None)
    labels["cloud"]["metadata_source"] = "dmi_labels"

    cloud = _host_facts(labels)["cloud"]

    assert (cloud["source"], cloud["region"], cloud["zone"], cloud["instance_type"]) == ("dmi_labels", None, None, "t3.micro")


def test_odd_types_and_long_values_are_dropped_or_cut():
    facts = _host_facts({"cloud": {"provider": "aws", "metadata": {"instance_type": ["x"], "region": "r" * 500, "zone": 7}},
                         "package_manager": {"a": 1}, "reboot_required": "yes", "time_sync": {"synchronized": "true"}})

    assert facts["cloud"]["instance_type"] is None and facts["cloud"]["zone"] is None
    assert len(facts["cloud"]["region"]) == 100
    assert (facts["package_manager"], facts["reboot_required"], facts["time_synchronized"]) == (None, None, None)


def test_a_non_string_provider_is_ignored():
    assert _host_facts({"cloud": {"provider": {"x": 1}}})["cloud"] is None


def test_package_manager_reboot_and_clock_are_passed_through_when_well_formed():
    facts = _host_facts({"package_manager": "dnf", "reboot_required": True, "time_sync": {"status": "available", "synchronized": False}})

    assert (facts["package_manager"], facts["reboot_required"], facts["time_synchronized"]) == ("dnf", True, False)


def test_an_unsupported_clock_check_is_unknown_not_false():
    assert _host_facts({"time_sync": {"status": "unsupported", "reason": "no timedatectl"}})["time_synchronized"] is None
