# Source-filtered UDP fanout

`MulticastRelay` delivers one group datagram to local UDP receivers. Each
receiver selects an IPv4 multicast group and an INCLUDE or EXCLUDE set of source
addresses. Subscription updates replace the receiver's filter for that group.
An INCLUDE filter with an empty set selects no source. An EXCLUDE filter with an
empty set selects them all. Leaving a group removes that receiver's membership.

`forward(group, source, payload)` sends the unchanged datagram to the matching
loopback endpoints. It returns an entry per attempted endpoint with any local
send error. UDP send success does not imply that a receiver read the packet.
A single caller supplies trusted ingress metadata and drives the relay. This is
a userspace adapter and does not join kernel multicast groups or parse IGMP.

## Run locally

Python 3.9 or newer, standard library only. The synthetic example uses a local
UDP socket and documentation-range logical source addresses.

```sh
python3 -m venv .venv
.venv/bin/python -m pip check
.venv/bin/python -B -m unittest -v
.venv/bin/python -B demo.py
```

The selected source delivers `b'mesh telemetry'`. A second source for the
same group produces zero deliveries.
