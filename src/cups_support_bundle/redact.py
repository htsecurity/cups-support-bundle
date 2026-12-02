from __future__ import annotations

import getpass
import ipaddress
import re
import socket
from dataclasses import dataclass, field


@dataclass(slots=True)
class Redactor:
    """Best-effort redaction for CUPS reports.

    It deliberately favors removing too much over leaking a secret. Users must
    still review the archive before sharing it.
    """

    hostname: str | None = None
    username: str | None = None
    redactions: int = 0
    _ip_map: dict[str, str] = field(default_factory=dict)
    _host_map: dict[str, str] = field(default_factory=dict)
    _mac_map: dict[str, str] = field(default_factory=dict)
    _uuid_map: dict[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.hostname is None:
            self.hostname = socket.gethostname()
        if self.username is None:
            try:
                self.username = getpass.getuser()
            except (KeyError, OSError):
                self.username = None

    def redact(self, text: str) -> str:
        if not text:
            return text

        text = self._sub(
            r"\b([a-z][a-z0-9+.-]*://)([^/\s@]+)@",
            lambda match: f"{match.group(1)}<credentials>@",
            text,
        )
        text = self._sub(
            r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b",
            "<email>",
            text,
            flags=re.IGNORECASE,
        )
        text = self._sub(
            r"(?im)^(\s*(?:AuthInfo|AuthInfoRequired|Password|Passwd|Secret|"
            r"Community|SNMPCommunity|AccessToken|BearerToken|PrivateKey|"
            r"SecretKey|ApiKey|DefaultAuthInfo)\s*[:=]\s*)(.+)$",
            lambda match: f"{match.group(1)}<redacted>",
            text,
        )
        text = self._sub(
            r"(?i)\b(serial(?:number)?|sn|s/n)\s*[:=]\s*([^\s;,&]+)",
            lambda match: f"{match.group(1)}=<serial>",
            text,
        )
        text = self._sub(
            r"(?i)\b(job-originating-user-name|job-originating-host-name|"
            r"printer-location)\s*[:=]\s*([^\n]+)",
            lambda match: f"{match.group(1)}=<redacted>",
            text,
        )
        text = self._sub(r"/home/[^/\s]+/", "/home/<user>/", text)
        text = self._sub(r"/Users/[^/\s]+/", "/Users/<user>/", text)
        text = self._sub(
            r"\b[0-9A-F]{2}(?::[0-9A-F]{2}){5}\b",
            lambda match: self._stable_mac(match.group()),
            text,
            flags=re.IGNORECASE,
        )
        text = self._sub(
            r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b",
            lambda match: self._stable_uuid(match.group()),
            text,
            flags=re.IGNORECASE,
        )
        text = self._sub(
            r"(?<![\w:])(?:[0-9A-F]{0,4}:){2,7}[0-9A-F:.]*(?![\w:])",
            self._redact_ipv6,
            text,
            flags=re.IGNORECASE,
        )
        text = self._sub(
            r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
            lambda match: self._stable_ip(match.group()),
            text,
        )
        text = self._sub(
            r"\b[a-z0-9][a-z0-9-]{0,62}\.local\.?",
            lambda match: self._stable_host(match.group().rstrip(".")),
            text,
            flags=re.IGNORECASE,
        )
        for literal, replacement in self._literals():
            if literal and literal in text:
                text = text.replace(literal, replacement)
                self.redactions += 1
        return text

    def _literals(self) -> list[tuple[str, str]]:
        values = []
        if self.hostname:
            values.append((self.hostname, "<host>"))
            short = self.hostname.split(".")[0]
            if short and short != self.hostname:
                values.append((short, "<host>"))
        if self.username:
            values.append((self.username, "<user>"))
        return sorted(values, key=lambda item: len(item[0]), reverse=True)

    def _stable_ip(self, value: str) -> str:
        if value in {"0.0.0.0", "127.0.0.1", "255.255.255.255"}:
            return value
        octets = value.split(".")
        if len(octets) != 4 or any(
            not part.isdigit() or int(part) > 255 for part in octets
        ):
            return value
        if value not in self._ip_map:
            self._ip_map[value] = f"192.0.2.{len(self._ip_map) + 1}"
        return self._ip_map[value]

    def _redact_ipv6(self, match: re.Match[str]) -> str:
        value = match.group()
        try:
            address = ipaddress.IPv6Address(value.split("%", 1)[0])
        except ipaddress.AddressValueError:
            return value
        if address.is_loopback or address.is_unspecified:
            return value
        return "2001:db8::<redacted>"

    def _stable_host(self, value: str) -> str:
        key = value.lower()
        if key not in self._host_map:
            self._host_map[key] = f"host-{len(self._host_map) + 1}.local"
        return self._host_map[key]

    def _stable_mac(self, value: str) -> str:
        key = value.lower()
        if key not in self._mac_map:
            self._mac_map[key] = f"00:00:5e:00:53:{len(self._mac_map) + 1:02x}"
        return self._mac_map[key]

    def _stable_uuid(self, value: str) -> str:
        key = value.lower()
        if key not in self._uuid_map:
            self._uuid_map[key] = (
                f"00000000-0000-0000-0000-{len(self._uuid_map) + 1:012d}"
            )
        return self._uuid_map[key]

    def _sub(
        self,
        pattern: str,
        replacement: object,
        text: str,
        *,
        flags: int = 0,
    ) -> str:
        def replace(match: re.Match[str]) -> str:
            result = replacement(match) if callable(replacement) else str(replacement)
            if result != match.group():
                self.redactions += 1
            return result

        return re.sub(pattern, replace, text, flags=flags)
