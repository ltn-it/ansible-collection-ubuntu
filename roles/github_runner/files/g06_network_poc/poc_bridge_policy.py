"""Render a bounded IPv4/IPv6 TCP policy for an exclusive G06 POC bridge.

This module has no host or workflow authority. A protected caller must verify
the lease, the two ports and the absence of an uplink before applying the rules.
The probe networks use static layer-two neighbours and have no default route.
"""

import ipaddress
import re


BRIDGE = "g06pocbr"
GUEST_PORT = "g06pocvm"
TARGET_PORT = "g06poctgt"
GUEST_MAC = "02:06:00:00:00:01"
TARGET_MAC = "02:06:00:00:00:02"
TCP_PORT = 18080
GUEST4 = ipaddress.IPv4Interface("10.77.6.2/24")
GUEST6 = ipaddress.IPv6Interface("fd77:6::2/64")
ALLOW4 = ipaddress.IPv4Address("10.77.6.10")
DENY4 = ipaddress.IPv4Address("10.77.6.11")
ALLOW6 = ipaddress.IPv6Address("fd77:6::10")
DENY6 = ipaddress.IPv6Address("fd77:6::11")
LEASE_ID = re.compile(r"[a-f0-9]{32}")


def _table(lease_id: str) -> str:
    if not isinstance(lease_id, str) or LEASE_ID.fullmatch(lease_id) is None:
        raise ValueError("Invalid POC lease identifier")
    return "g06_poc_" + lease_id


def rules(lease_id: str, *, expires_at: int, now: int, admitted: bool = True) -> str:
    """Allow only the fixed tuples, with a non-renewable packet-time deadline."""
    table = _table(lease_id)
    if (type(now) is not int or type(expires_at) is not int
            or not 0 < now < expires_at <= min(now + 120, 4294967295)):
        raise ValueError("Invalid POC network deadline")
    if type(admitted) is not bool:
        raise ValueError("Invalid POC grant disposition")
    elements4 = f" elements = {{ {ALLOW4} . {TCP_PORT} }};" if admitted else ""
    elements6 = f" elements = {{ {ALLOW6} . {TCP_PORT} }};" if admitted else ""
    guest = f'iifname "{GUEST_PORT}" oifname "{TARGET_PORT}" ether saddr {GUEST_MAC} ether daddr {TARGET_MAC}'
    target = f'iifname "{TARGET_PORT}" oifname "{GUEST_PORT}" ether saddr {TARGET_MAC} ether daddr {GUEST_MAC}'
    return f'''table bridge {table} {{
    set admitted4 {{ type ipv4_addr . inet_service;{elements4} }}
    set admitted6 {{ type ipv6_addr . inet_service;{elements6} }}
    counter allow_v4 {{}}
    counter allow_v6 {{}}
    counter deny_v4 {{}}
    counter deny_v6 {{}}
    counter deny_other {{}}
    chain input {{
        type filter hook input priority -310; policy accept;
        iifname {{ "{GUEST_PORT}", "{TARGET_PORT}" }} drop
    }}
    chain output {{
        type filter hook output priority -310; policy accept;
        oifname {{ "{GUEST_PORT}", "{TARGET_PORT}" }} drop
    }}
    chain forward {{
        type filter hook forward priority -310; policy accept;
        {guest} ip saddr {GUEST4.ip} ip daddr . tcp dport @admitted4 meta time < {expires_at} counter name allow_v4 accept
        {guest} ip6 saddr {GUEST6.ip} ip6 daddr . tcp dport @admitted6 meta time < {expires_at} counter name allow_v6 accept
        {target} ip daddr {GUEST4.ip} ip saddr . tcp sport @admitted4 tcp flags & ack == ack meta time < {expires_at} counter name allow_v4 accept
        {target} ip6 daddr {GUEST6.ip} ip6 saddr . tcp sport @admitted6 tcp flags & ack == ack meta time < {expires_at} counter name allow_v6 accept
        iifname "{GUEST_PORT}" ether type ip counter name deny_v4 drop
        iifname "{GUEST_PORT}" ether type ip6 counter name deny_v6 drop
        iifname {{ "{GUEST_PORT}", "{TARGET_PORT}" }} counter name deny_other drop
        oifname {{ "{GUEST_PORT}", "{TARGET_PORT}" }} counter name deny_other drop
    }}
}}
'''


def withdraw(lease_id: str) -> str:
    """Remove both grants in a single transaction while retaining drop rules."""
    table = _table(lease_id)
    return f"flush set bridge {table} admitted4\nflush set bridge {table} admitted6\n"
