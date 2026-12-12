import pytest
from fastapi import HTTPException
from fastapi.security import HTTPAuthorizationCredentials
from core.api_auth import get_api_role
from core.security import validate_collector_url
from core.config import settings


@pytest.mark.asyncio
async def test_api_auth_fails_closed_without_configured_tokens(monkeypatch):
    monkeypatch.setattr(settings, "PALANTIR_API_READ_TOKEN", "")
    monkeypatch.setattr(settings, "PALANTIR_API_ADMIN_TOKEN", "")
    monkeypatch.setattr(settings, "PALANTIR_API_ENROLL_TOKEN", "")

    with pytest.raises(HTTPException) as error:
        await get_api_role(None)

    assert error.value.status_code == 503


@pytest.mark.asyncio
async def test_api_auth_recognizes_distinct_roles(monkeypatch):
    tokens = {
        "read": "read-token-" + "r" * 40,
        "admin": "admin-token-" + "a" * 40,
        "enroll": "enroll-token-" + "e" * 40,
    }
    monkeypatch.setattr(settings, "PALANTIR_API_READ_TOKEN", tokens["read"])
    monkeypatch.setattr(settings, "PALANTIR_API_ADMIN_TOKEN", tokens["admin"])
    monkeypatch.setattr(settings, "PALANTIR_API_ENROLL_TOKEN", tokens["enroll"])

    for role, token in tokens.items():
        credentials = HTTPAuthorizationCredentials(scheme="Bearer", credentials=token)
        assert await get_api_role(credentials) == role


def test_validate_collector_url_valid():
    assert validate_collector_url("http://192.168.1.100:20000") == "http://192.168.1.100:20000"
    assert validate_collector_url("http://collector:20000/") == "http://collector:20000"
    assert validate_collector_url("https://monitoring.corp.internal:20000/agent") == "https://monitoring.corp.internal:20000/agent"
    assert validate_collector_url("http://127.0.0.1:20000") == "http://127.0.0.1:20000"
    assert validate_collector_url("http://localhost:20000") == "http://localhost:20000"


def test_validate_collector_url_disallowed_schemes():
    with pytest.raises(ValueError, match="Invalid URL scheme"):
        validate_collector_url("ftp://sensor:20000")

    with pytest.raises(ValueError, match="Invalid URL scheme"):
        validate_collector_url("gopher://sensor:20000")

    with pytest.raises(ValueError, match="Invalid URL scheme"):
        validate_collector_url("file:///etc/passwd")


def test_validate_collector_url_embedded_credentials():
    with pytest.raises(ValueError, match="embedded user credentials"):
        validate_collector_url("http://admin:secret@collector:20000")


def test_validate_collector_url_cloud_metadata_blocked():
    # IPv4 link-local IMDS
    with pytest.raises(ValueError, match="cloud metadata"):
        validate_collector_url("http://169.254.169.254/latest/meta-data")

    # AWS IMDSv2 IPv6
    with pytest.raises(ValueError, match="cloud metadata"):
        validate_collector_url("http://[fd00:ec2::254]:80")

    # GCP internal metadata hostname
    with pytest.raises(ValueError, match="cloud metadata"):
        validate_collector_url("http://metadata.google.internal/computeMetadata/v1/")

    with pytest.raises(ValueError, match="cloud metadata"):
        validate_collector_url("http://metadata/computeMetadata/v1/")


def test_validate_collector_url_forbidden_loopback_ports():
    # PostgreSQL port 5432
    with pytest.raises(ValueError, match="Loopback access to sensitive port 5432"):
        validate_collector_url("http://127.0.0.1:5432")

    # Redis port 6379
    with pytest.raises(ValueError, match="Loopback access to sensitive port 6379"):
        validate_collector_url("http://localhost:6379")

    # SSH port 22
    with pytest.raises(ValueError, match="Loopback access to sensitive port 22"):
        validate_collector_url("http://127.0.0.1:22")

    # Palantir Backend port 8000
    with pytest.raises(ValueError, match="Loopback access to sensitive port 8000"):
        validate_collector_url("http://127.0.0.1:8000")


def test_validate_collector_url_malformed():
    with pytest.raises(ValueError):
        validate_collector_url("")

    with pytest.raises(ValueError):
        validate_collector_url(None)

    with pytest.raises(ValueError, match="missing hostname"):
        validate_collector_url("http://:20000")


# --- a collector address may not lead into the master's own network -----------------------------------------------

import core.security as security
from core.security import ensure_collector_host_allowed


@pytest.mark.parametrize("url", [
    "http://10.213.77.5:6379",       # another container, any port
    "http://10.213.77.5:20000",
    "http://redis:6379",             # compose service names
    "http://postgres:5432",
    "http://backend:8000",
    "http://authentik-server:9000",
])
def test_the_masters_own_network_and_services_are_not_collectors(url):
    with pytest.raises(ValueError, match="cannot be used as a collector"):
        validate_collector_url(url)


def test_the_docker_gateway_is_the_local_host_and_keeps_its_sensitive_ports_closed():
    assert validate_collector_url("http://10.213.77.1:20000") == "http://10.213.77.1:20000"
    with pytest.raises(ValueError, match="sensitive port 5432"):
        validate_collector_url("http://10.213.77.1:5432")


def _answers(monkeypatch, *replies):
    queue = list(replies)

    async def resolve(_host, _port):
        return queue.pop(0) if len(queue) > 1 else queue[0]

    monkeypatch.setattr(security, "_resolve", resolve)
    security._checked.clear()


@pytest.mark.asyncio
@pytest.mark.parametrize("answer, port", [
    (["169.254.169.254"], 80),       # a name that points at the cloud metadata service
    (["127.0.0.1"], 6379),           # a name that points at this machine's Redis
    (["10.213.77.3"], 20000),        # a name that points at a master container
    (["8.8.8.8", "169.254.169.254"], 80),  # one bad answer among good ones
])
async def test_a_name_that_resolves_to_a_forbidden_address_is_refused(monkeypatch, answer, port):
    _answers(monkeypatch, answer)
    with pytest.raises(ValueError, match="cannot be used as a collector"):
        await ensure_collector_host_allowed(f"http://sensor.example.org:{port}", now=0)


@pytest.mark.asyncio
async def test_a_name_that_changes_its_answer_is_refused_once_the_check_expires(monkeypatch):
    _answers(monkeypatch, ["8.8.8.8"], ["169.254.169.254"])  # DNS rebinding
    url = "http://sensor.example.org:20000"
    await ensure_collector_host_allowed(url, now=0)
    await ensure_collector_host_allowed(url, now=security.HOST_CHECK_TTL_SECONDS - 1)  # still the remembered answer
    with pytest.raises(ValueError):
        await ensure_collector_host_allowed(url, now=security.HOST_CHECK_TTL_SECONDS + 1)


@pytest.mark.asyncio
async def test_a_name_that_does_not_resolve_is_left_to_fail_at_connect(monkeypatch):
    _answers(monkeypatch, [])
    await ensure_collector_host_allowed("http://nowhere.example.org:20000", now=0)


@pytest.mark.asyncio
async def test_an_address_literal_is_not_looked_up(monkeypatch):
    async def resolve(*_args):
        raise AssertionError("a literal address needs no lookup")

    monkeypatch.setattr(security, "_resolve", resolve)
    await ensure_collector_host_allowed("http://192.168.1.50:20000", now=0)


# --- secrets from files, and rotating a token without downtime ---------------------------------------------------

from core.config import Settings

OLD_ADMIN = "old-admin-token-" + "o" * 40
NEW_ADMIN = "new-admin-token-" + "n" * 40


@pytest.mark.asyncio
async def test_a_previous_token_still_works_for_its_own_role_while_a_rotation_finishes(monkeypatch):
    monkeypatch.setattr(settings, "PALANTIR_API_ADMIN_TOKEN", NEW_ADMIN)
    monkeypatch.setattr(settings, "PALANTIR_API_PREVIOUS_TOKENS", f"admin:{OLD_ADMIN}")
    for token in (NEW_ADMIN, OLD_ADMIN):
        assert await get_api_role(HTTPAuthorizationCredentials(scheme="Bearer", credentials=token)) == "admin"
    with pytest.raises(HTTPException) as refused:
        await get_api_role(HTTPAuthorizationCredentials(scheme="Bearer", credentials="x" * 40))
    assert refused.value.status_code == 401


@pytest.mark.parametrize("previous, reason", [
    (f"admin:{NEW_ADMIN}", "distinct"),            # the same as a current token
    ("admin:short", "32 characters"),
    (f"root:{OLD_ADMIN}", "role"),                 # not a role
    (OLD_ADMIN, "role"),                           # no role given
    (f"admin:{OLD_ADMIN},read:{OLD_ADMIN}", "distinct"),
])
def test_a_previous_token_must_be_a_strong_distinct_token_of_a_real_role(previous, reason):
    with pytest.raises(ValueError, match=reason):
        Settings(_env_file=None, PALANTIR_API_ADMIN_TOKEN=NEW_ADMIN, PALANTIR_API_PREVIOUS_TOKENS=previous)


def test_a_secret_can_come_from_a_file_and_the_environment_still_wins(tmp_path, monkeypatch):
    (tmp_path / "PALANTIR_API_READ_TOKEN").write_text("file-read-token-" + "f" * 32 + "\n")  # a trailing newline is not part of it
    (tmp_path / "PALANTIR_API_ADMIN_TOKEN").write_text(NEW_ADMIN + "\n")
    monkeypatch.delenv("PALANTIR_API_READ_TOKEN", raising=False)
    monkeypatch.setenv("PALANTIR_API_ADMIN_TOKEN", "env-admin-token-" + "e" * 32)
    loaded = Settings(_env_file=None, _secrets_dir=str(tmp_path))
    assert loaded.PALANTIR_API_READ_TOKEN == "file-read-token-" + "f" * 32
    assert loaded.PALANTIR_API_ADMIN_TOKEN == "env-admin-token-" + "e" * 32


@pytest.mark.parametrize("url", ["", "https://llm.example.com/v1/chat/completions", "http://ollama:11434/v1/chat/completions"])
def test_a_model_url_that_is_a_plain_web_address_is_accepted(url):
    assert Settings(_env_file=None, COPILOT_LLM_URL=url).COPILOT_LLM_URL == url


@pytest.mark.parametrize("url", [
    "file:///etc/passwd", "ftp://example.com/x", "https://user:pass@llm.example.com/v1", "http://169.254.169.254/latest/meta-data",
    "http://[fd00:ec2::254]/x", "not a url",
])
def test_a_model_url_that_could_reach_something_else_is_refused(url):
    with pytest.raises(ValueError, match="COPILOT_LLM_URL"):
        Settings(_env_file=None, COPILOT_LLM_URL=url)
