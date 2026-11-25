import smtplib
from email.message import EmailMessage
from email.utils import formataddr

from config import Config


class MailerError(RuntimeError):
    pass


def _smtp_configured() -> bool:
    return bool(Config.SMTP_HOST and Config.SMTP_USER and Config.SMTP_PASSWORD)


def send_email(to_address: str, subject: str, text_body: str, html_body: str = None) -> None:
    if not _smtp_configured():
        raise MailerError(
            "SMTP is not configured. Set SMTP_HOST, SMTP_PORT, SMTP_USER, "
            "SMTP_PASSWORD, SMTP_FROM as environment variables."
        )

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = formataddr((Config.SMTP_FROM_NAME, Config.SMTP_FROM))
    msg["To"] = to_address
    msg.set_content(text_body)

    if html_body:
        msg.add_alternative(html_body, subtype="html")

    try:
        if Config.SMTP_PORT == 465:
            with smtplib.SMTP_SSL(Config.SMTP_HOST, Config.SMTP_PORT, timeout=20) as server:
                server.login(Config.SMTP_USER, Config.SMTP_PASSWORD)
                server.send_message(msg)
        else:
            with smtplib.SMTP(Config.SMTP_HOST, Config.SMTP_PORT, timeout=20) as server:
                server.ehlo()
                if Config.SMTP_USE_TLS:
                    server.starttls()
                    server.ehlo()
                server.login(Config.SMTP_USER, Config.SMTP_PASSWORD)
                server.send_message(msg)
    except smtplib.SMTPException as e:
        raise MailerError(f"SMTP failure: {e}")
    except OSError as e:
        raise MailerError(f"Network failure while sending email: {e}")