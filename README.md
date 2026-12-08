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

## Optional upstream receive control

Construct the relay with an injected local adapter to manage what the upstream
is allowed to receive:

```python
relay = MulticastRelay(upstream=adapter)
```

The adapter implements `program(group, slot, selector)` where `slot` is `0` or
`1` and `selector` is `None` (release the slot) or
`(mode, frozenset[str])` with at most 128 IPv4 sources per slot. It returns
`True` when the selector was applied and `False` to leave the slot untouched.
It may call `relay.ingest(group, source, payload, packet_id)` re-entrantly from
within `program`, including after a refusal; every call runs on one thread.

In managed mode `subscribe` and `leave` raise `ValueError`; memberships change
only through `replace_group(group, memberships)`, which atomically replaces all
memberships of a group. The mapping keys are loopback endpoints and the values
are the same `(mode, sources)` filters as before; an empty mapping clears the
group. At most 32 groups (with members or pending cleanup), 8 endpoints per
group and 8 sources per filter are allowed, and an invalid replacement raises
`ValueError` before the upstream is touched. `forward` keeps delivering trusted
ingress to the memberships currently in force.

A replacement reconciles the two slots in three phases: cover every old and
candidate requirement, switch memberships only after the upstream confirms the
candidate reception, then narrow to exactly the sources still required. It
returns:

- `rejected` — refused before the switch; the old memberships stay in force and
  a different target is refused until the same target is retried.
- `cleanup_pending` — memberships already switched, but a post-switch slot
  release was refused; retrying the same target completes the cleanup.
- `applied` — stable; one group occupies at most one slot selecting exactly the
  sources a current member needs, or no slots when nothing is needed.

`ingest` suppresses duplicates with a per-group 64-id sliding window over the
largest packet id seen. Only the first in-window arrival (ids may arrive out of
order) is delivered under the memberships current at that callback, and it
returns the same `Delivery` receipts as `forward`; repeats and callbacks older
than the window return `()`. A first copy that matched nobody is never
re-delivered by a later duplicate. Clearing a group resets its window.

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
