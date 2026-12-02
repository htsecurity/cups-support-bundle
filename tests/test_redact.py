from cups_support_bundle.redact import Redactor


def test_redacts_network_identity_and_credentials() -> None:
    redactor = Redactor(hostname="alice-laptop.local", username="alice")

    text = redactor.redact(
        "uri=ipp://admin:secret@printer.local/ipp/print\n"
        "device=ipp://192.168.1.44/ipp/print\n"
        "mac=3c:52:82:11:22:33\n"
        "uuid=69278ae2-ecbe-3c84-55b3-0820051fe753\n"
        "serial=CN12345678\n"
        "password=hunter2\n"
        "email=alice@example.com\n"
        "path=/home/alice/Documents/private.pdf\n"
        "ipv6=2001:db8:1:2::1"
    )

    assert "secret" not in text
    assert "admin" not in text
    assert "192.168.1.44" not in text
    assert "3c:52:82:11:22:33" not in text
    assert "69278ae2-ecbe-3c84-55b3-0820051fe753" not in text
    assert "CN12345678" not in text
    assert "hunter2" not in text
    assert "alice@example.com" not in text
    assert "/home/alice/" not in text
    assert "2001:db8:1:2::1" not in text
    assert "192.0.2.1" in text
    assert redactor.redactions >= 8


def test_time_is_not_mistaken_for_ipv6() -> None:
    redactor = Redactor(hostname="host", username="user")

    text = redactor.redact("12:34:56 printer started")

    assert text == "12:34:56 printer started"


def test_literal_hostname_and_username_are_replaced() -> None:
    redactor = Redactor(hostname="workstation", username="bob")

    text = redactor.redact("workstation bob /Users/bob/Documents/a.pdf")

    assert "workstation" not in text
    assert "bob" not in text
    assert "<host>" in text
    assert "<user>" in text
