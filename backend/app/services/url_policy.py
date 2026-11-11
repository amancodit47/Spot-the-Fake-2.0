"""Destination classification shared by backend API routes."""

import ipaddress
import re
from urllib.parse import urlsplit


_LOCALHOST_NAME = re.compile(
    r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*localhost\.?$",
    re.IGNORECASE,
)
_DNS_NAME = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$",
    re.IGNORECASE,
)
_RFC1918 = tuple(
    ipaddress.ip_network(network)
    for network in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
)
_LINK_LOCAL = tuple(
    ipaddress.ip_network(network)
    for network in ("169.254.0.0/16", "fe80::/10")
)
_ULA = ipaddress.ip_network("fc00::/7")


def classify_destination(value: str) -> str:
    """Return loopback, private-network, public, or invalid for HTTP(S) URLs."""
    try:
        parsed = urlsplit(value)
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc:
            return "invalid"
        # Accessing .port forces urllib to reject malformed or out-of-range ports.
        _ = parsed.port
        if parsed.username is not None or parsed.password is not None:
            return "invalid"
        host = parsed.hostname
        if not host:
            return "invalid"
        host = host.lower()
        if host.endswith(".."):
            return "invalid"
        if host.endswith("."):
            host = host[:-1]
        if _LOCALHOST_NAME.fullmatch(host):
            return "loopback"
        address = _parse_whatwg_ipv4(host)
        if address is None:
            try:
                address = ipaddress.ip_address(host)
            except ValueError:
                if re.fullmatch(r"[0-9a-fx.]+", host) and any(char.isdigit() for char in host):
                    return "invalid"
                address = None
        if address is None:
            ascii_host = host.encode("idna").decode("ascii")
            return "public" if _DNS_NAME.fullmatch(ascii_host) else "invalid"
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
            address = address.ipv4_mapped
        if address.is_loopback:
            return "loopback"
        if any(address.version == network.version and address in network for network in _RFC1918 + _LINK_LOCAL):
            return "private-network"
        if isinstance(address, ipaddress.IPv6Address) and address in _ULA:
            return "private-network"
        return "public"
    except (ValueError, TypeError):
        return "invalid"


def is_trusted_loopback_url(value: str) -> bool:
    return classify_destination(value) == "loopback"


def _parse_whatwg_ipv4(host: str) -> ipaddress.IPv4Address | None:
    """Canonicalize legacy numeric IPv4 URL spellings (127.1, hex, octal)."""
    parts = host.split(".")
    if parts and parts[-1] == "":
        parts.pop()
    if not parts or len(parts) > 4:
        return None

    numbers: list[int] = []
    for part in parts:
        if not part:
            return None
        base = 10
        digits = part
        if len(part) >= 2 and part[:2].lower() == "0x":
            base, digits = 16, part[2:]
            if not digits:
                digits = "0"
        elif len(part) > 1 and part.startswith("0"):
            base, digits = 8, part[1:]
        allowed = "0123456789abcdef"[:base] if base == 16 else "01234567" if base == 8 else "0123456789"
        if any(char.lower() not in allowed for char in digits):
            return None
        try:
            numbers.append(int(digits, base))
        except ValueError:
            return None

    if any(number > 255 for number in numbers[:-1]):
        return None
    if numbers[-1] >= 256 ** (5 - len(numbers)):
        return None
    value = numbers[-1]
    for index, number in enumerate(numbers[:-1]):
        value += number << (8 * (3 - index))
    return ipaddress.IPv4Address(value)
