"""User-space source-specific multicast forwarding to loopback receivers."""
import ipaddress
import socket
from dataclasses import dataclass


@dataclass(frozen=True)
class Delivery:
    receiver: tuple
    error: str = ''


def _group(value):
    address = ipaddress.IPv4Address(value)
    if not address.is_multicast:
        raise ValueError('group must be an IPv4 multicast address')
    return address


def _source(value):
    address = ipaddress.IPv4Address(value)
    if address.is_multicast or address.is_unspecified or int(address) == 0xffffffff:
        raise ValueError('source must be an IPv4 unicast address')
    return address


class MulticastRelay:
    def __init__(self):
        self._routes = {}
        self._sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def close(self):
        self._sender.close()

    def subscribe(self, group, receiver, mode, sources):
        """Replace one receiver's INCLUDE or EXCLUDE filter for a group."""
        group = _group(group)
        host, port = receiver
        address = ipaddress.IPv4Address(host)
        if not address.is_loopback or type(port) is not int or not 1 <= port <= 65535:
            raise ValueError('expected an IPv4 loopback receiver and UDP port')
        if mode not in ('include', 'exclude'):
            raise ValueError('expected include or exclude')
        self._routes.setdefault(group, {})[(str(address), port)] = (
            mode, frozenset(_source(value) for value in sources)
        )

    def leave(self, group, receiver):
        group = _group(group)
        routes = self._routes.get(group)
        if routes is not None:
            routes.pop(receiver, None)
            if not routes:
                del self._routes[group]

    def forward(self, group, source, payload):
        """Send original payload bytes to every receiver matching the source."""
        group, source = _group(group), _source(source)
        if not isinstance(payload, bytes) or len(payload) > 65507:
            raise ValueError('expected a UDP payload of at most 65507 bytes')
        if self._sender.fileno() < 0:
            raise ValueError('relay is closed')
        deliveries = []
        for receiver, (mode, sources) in sorted(self._routes.get(group, {}).items()):
            allowed = (source in sources) if mode == 'include' else (source not in sources)
            if allowed:
                try:
                    self._sender.sendto(payload, receiver)
                except OSError as exc:
                    deliveries.append(Delivery(receiver, str(exc)))
                else:
                    deliveries.append(Delivery(receiver))
        return tuple(deliveries)
