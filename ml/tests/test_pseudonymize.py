import os
import subprocess
import sys

import polars as pl
import pytest

from ml.intake.pseudonymize import Pseudonymizer, refuse_raw_names
from ml.intake.verify import REPO

KEY = "k" * 32


def test_one_address_has_one_code_however_it_is_written_and_whoever_asks():
    codes = Pseudonymizer(KEY)
    assert codes.address("10.0.0.1") == Pseudonymizer(KEY).address("10.0.0.1")
    assert codes.address("2001:db8::1") == codes.address("2001:0DB8:0:0:0:0:0:1")
    assert codes.domain("Example.TEST.") == codes.domain("example.test")
    assert len({codes.address("10.0.0.1"), codes.address("10.0.0.2"), codes.domain("10.0.0.1"), Pseudonymizer("z" * 32).address("10.0.0.1")}) == 4
    assert "10.0.0.1" not in codes.address("10.0.0.1")


def test_a_second_process_gives_the_same_code():
    code = "from ml.intake.pseudonymize import Pseudonymizer; print(Pseudonymizer.from_environment().address('10.0.0.1'))"
    out = subprocess.run([sys.executable, "-c", code], cwd=REPO, env={**os.environ, "ML_PSEUDONYM_KEY": KEY}, capture_output=True, text=True, check=True)
    assert out.stdout.strip() == Pseudonymizer(KEY).address("10.0.0.1")


@pytest.mark.parametrize("value", [None, "", "short"])
def test_without_a_proper_key_it_stops_and_does_not_show_the_key(monkeypatch, value):
    monkeypatch.delenv("ML_PSEUDONYM_KEY", raising=False)
    if value is not None:
        monkeypatch.setenv("ML_PSEUDONYM_KEY", value)
    with pytest.raises(SystemExit) as stopped:
        Pseudonymizer.from_environment()
    assert "ML_PSEUDONYM_KEY" in str(stopped.value) and (not value or value not in str(stopped.value))


def test_the_key_never_shows_when_the_object_is_printed():
    assert KEY not in repr(Pseudonymizer(KEY)) and KEY not in str(vars(Pseudonymizer(KEY)))


@pytest.mark.parametrize("leak", ["10.0.0.1", "2001:db8::1", "mail.company.test", "FILESERVER", "ip_short", ""])
def test_a_table_with_a_real_name_is_refused_without_repeating_it(leak):
    good = pl.DataFrame({"host": [Pseudonymizer(KEY).address("10.0.0.1")], "dataset": ["ds-0001"], "protocol": ["tcp"], "flows": [1.0]})
    refuse_raw_names(good)
    with pytest.raises(ValueError, match="host") as refused:
        refuse_raw_names(pl.concat([good, good.with_columns(host=pl.lit(leak))]))
    assert not leak or leak not in str(refused.value)
