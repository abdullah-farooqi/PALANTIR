"""Reusable SMTP sending (standard library only).

Anything that needs to send mail calls send_email() with an SmtpConfig. load_config() gives the
account saved in the dashboard (password encrypted in the database), otherwise the .env one.
"""

import base64
import hashlib
import json
import smtplib
import ssl
from dataclasses import asdict, dataclass, field
from email.message import EmailMessage

from core.config import settings

SMTP_TIMEOUT_SECONDS = 10
SENDER_SETTING_KEY = "smtp_sender"  # row in app_settings


class SenderConfigError(Exception):
    """The saved sender account cannot be used. The message is safe to show."""


def _cipher():
    if len(settings.PALANTIR_SETTINGS_KEY) < 32:
        raise SenderConfigError("Set PALANTIR_SETTINGS_KEY (32 characters or more) on the backend and worker")
    try:
        from cryptography.fernet import Fernet  # imported here so an older image can still start
    except ImportError:
        raise SenderConfigError("Rebuild the backend image: the 'cryptography' library is missing") from None
    # The key lives only in the environment, so a database copy alone does not reveal the password.
    return Fernet(base64.urlsafe_b64encode(hashlib.sha256(settings.PALANTIR_SETTINGS_KEY.encode()).digest()))


def dump_config(config: "SmtpConfig") -> str:
    """Serialise for storage with the password encrypted."""
    data = asdict(config)
    data["password"] = _cipher().encrypt(config.password.encode()).decode()
    return json.dumps(data)


def load_config(saved: str | None) -> "SmtpConfig":
    """``saved`` is the stored value, or None to use .env. Never falls back silently to another account."""
    if saved is None:
        return SmtpConfig.from_settings()
    cipher = _cipher()
    from cryptography.fernet import InvalidToken

    try:
        data = json.loads(saved)
        data["password"] = cipher.decrypt(data["password"].encode()).decode()
        return SmtpConfig(**data)
    except (InvalidToken, ValueError, KeyError, TypeError):
        raise SenderConfigError(
            "The saved password cannot be decrypted (was PALANTIR_SETTINGS_KEY changed?). Save the sender again"
        ) from None


@dataclass(frozen=True)
class SmtpConfig:
    host: str
    port: int
    sender: str
    user: str = ""
    password: str = field(default="", repr=False)  # keeps it out of logs and tracebacks
    use_tls: bool = True
    use_ssl: bool = False

    @classmethod
    def from_settings(cls) -> "SmtpConfig":
        return cls(
            host=settings.SMTP_HOST, port=settings.SMTP_PORT, sender=settings.ALERT_EMAIL_FROM,
            user=settings.SMTP_USER, password=settings.SMTP_PASSWORD,
            use_tls=settings.SMTP_USE_TLS, use_ssl=settings.SMTP_USE_SSL,
        )


def describe_smtp_error(exc: Exception) -> str:
    """Error text that is safe to log or return: never the server's reply, which could echo what we sent."""
    if isinstance(exc, smtplib.SMTPAuthenticationError):
        return f"SMTP authentication failed (code {exc.smtp_code})"
    if isinstance(exc, smtplib.SMTPResponseException):
        return f"{type(exc).__name__} (code {exc.smtp_code})"
    if isinstance(exc, smtplib.SMTPException):
        return type(exc).__name__
    if isinstance(exc, OSError):
        return f"{type(exc).__name__}: {exc.strerror or 'connection to the SMTP server failed'}"
    return type(exc).__name__


def send_email(to_addrs: list[str], subject: str, body: str, config: SmtpConfig) -> None:
    message = EmailMessage()
    message["From"] = config.sender
    message["To"] = ", ".join(to_addrs)
    # Subjects can carry outside text (webhook alert names); a newline must not reach a header.
    message["Subject"] = " ".join(subject.split())
    message.set_content(body)

    context = ssl.create_default_context()  # smtplib does not verify certificates by default
    if config.use_ssl:
        client = smtplib.SMTP_SSL(config.host, config.port, timeout=SMTP_TIMEOUT_SECONDS, context=context)
    else:
        client = smtplib.SMTP(config.host, config.port, timeout=SMTP_TIMEOUT_SECONDS)
    with client as smtp:
        if config.use_tls and not config.use_ssl:
            smtp.starttls(context=context)
        if config.user:
            smtp.login(config.user, config.password)
        smtp.send_message(message)
