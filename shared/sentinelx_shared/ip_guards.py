"""IP address safety guards for isolated lab targeting and threat intel privacy."""

from __future__ import annotations

import ipaddress
import socket
from collections.abc import Iterable

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network
IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address

DEFAULT_LAB_CIDRS = ("172.28.10.0/24", "172.28.20.0/24")


class LabTargetViolation(ValueError):
    """Raised when an attack simulator or block-IP action targets a non-lab IP."""


def parse_allowed_cidrs(cidrs: str | Iterable[str]) -> list[IPNetwork]:
    """Parse a comma-separated string or iterable of CIDRs into network objects."""
    if isinstance(cidrs, str):
        raw_items = [item.strip() for item in cidrs.split(",") if item.strip()]
    else:
        raw_items = [str(item).strip() for item in cidrs if str(item).strip()]
    if not raw_items:
        raise ValueError("At least one allowed lab CIDR must be configured")
    networks: list[IPNetwork] = []
    for item in raw_items:
        net = ipaddress.ip_network(item, strict=False)
        if net.is_global:
            raise LabTargetViolation(
                f"Refusing to allow public/global CIDR '{net}' in lab allowlist"
            )
        networks.append(net)
    return networks


def is_public_routable_ip(ip_str: str) -> bool:
    """Return True strictly for globally routable public IPs safe for external TI lookup."""
    try:
        addr = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return False
    return (
        addr.is_global
        and not addr.is_private
        and not addr.is_loopback
        and not addr.is_link_local
        and not addr.is_multicast
        and not addr.is_reserved
        and not addr.is_unspecified
    )


def is_in_allowed_cidrs(ip_str: str, allowed_networks: Iterable[IPNetwork]) -> bool:
    """Return True if ip_str is a valid non-global IP inside any allowed lab CIDR."""
    try:
        addr = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return False
    if addr.is_global or addr.is_multicast or addr.is_unspecified:
        return False
    return any(addr in net for net in allowed_networks)


def assert_in_lab_subnets(
    target: str,
    allowed_cidrs: str | Iterable[str] | Iterable[IPNetwork] = DEFAULT_LAB_CIDRS,
    resolve_hostnames: bool = False,
) -> IPAddress:
    """Validate that a target IP (or optional hostname) resides inside the lab subnets.

    Raises LabTargetViolation on any invalid, public, loopback, or out-of-range target.
    """
    cleaned = target.strip()
    if not cleaned:
        raise LabTargetViolation("Empty target is not allowed")

    networks: list[IPNetwork] = []
    if isinstance(allowed_cidrs, str):
        networks = parse_allowed_cidrs(allowed_cidrs)
    else:
        for item in allowed_cidrs:
            if isinstance(item, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
                if item.is_global:
                    raise LabTargetViolation(f"Public CIDR '{item}' rejected")
                networks.append(item)
            else:
                networks.extend(parse_allowed_cidrs([str(item)]))

    try:
        addr = ipaddress.ip_address(cleaned)
    except ValueError as exc:
        if not resolve_hostnames:
            raise LabTargetViolation(
                f"Target '{cleaned}' is not a valid IP address inside the lab subnets"
            ) from exc
        try:
            resolved = socket.gethostbyname(cleaned)
            addr = ipaddress.ip_address(resolved)
        except OSError as res_exc:
            raise LabTargetViolation(
                f"Unable to resolve target hostname '{cleaned}'"
            ) from res_exc

    if addr.is_global or not any(addr in net for net in networks):
        allowed_str = ", ".join(str(n) for n in networks)
        raise LabTargetViolation(
            f"Target IP '{addr}' is outside allowed lab subnets ({allowed_str}); refusing action"
        )
    return addr
