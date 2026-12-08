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

## Large loopback records

`offer_record(group, source, record_id, body)` delivers one record (a `bytes`
body of 1025-32768 bytes) to every endpoint whose currently live membership
matches `source`, using the same group/source validation as `forward`. The
record id is a positive unsigned 64-bit integer, scoped to the relay instance,
and must exceed the largest id accepted so far; invalid ids, bodies or more
than 8 matched endpoints raise `ValueError`. The relay holds at most 32
unfinished records and at most one unacknowledged record per endpoint across
all groups. The result is one of:

- `accepted` — the first round of datagrams was sent and the destination set
  was frozen; later subscription changes only affect new records.
- `no_receivers` — no endpoint matches the source.
- `busy` — a matched endpoint already holds an unacknowledged record, or the
  32-record limit is reached.

Both rejection results send no datagram, take no endpoint credit and consume
no record id.

The body is split into 1024-byte chunks, each sent in one datagram with a
14-byte header (magic, record id, chunk index, chunk count), so every datagram
is at most 1038 bytes (never more than the 1088-byte allowance). For each
record/destination pair at most `ceil(len(body)/1024)+1` datagrams are sent in
total, first round plus at most one repair round; the budget counts lost
datagrams too. With no loss the body is complete after the first round; with
any single datagram lost (the rest may arrive out of order) one repair round
is enough to finish within budget.

A `RecordReceiver(endpoint)` reassembles the datagrams for one relay at one
endpoint and keeps only the current record. Feed every datagram read from the
real loopback socket to `feed(datagram)`; legacy `forward` packets have no
record magic and are ignored. `take(record_id)` returns the original body
exactly once when complete and `None` otherwise. After draining a round and
taking any completed body, call `feedback(record_id)` (`()` when complete,
the missing chunk indexes otherwise, or `None` for an unknown record) and hand
it to `relay.ack_record(record_id, endpoint, feedback)`. That returns
`confirmed` (releasing only that endpoint's credit for that record),
`pending` (one repair round at most) or `ignored` for already confirmed,
cancelled, unknown-endpoint or unknown-record feedback, in which case nothing
is sent and no other credit is released. `cancel_record(record_id)` abandons
the record's outstanding deliveries and releases its remaining credit;
cancelling twice is harmless. Calls are serialized and feedback is a trusted
local call; state lives only for the lifetime of the relay instance.

By default datagrams go to the real loopback endpoint through the relay's
UDP socket. The constructor accepts an optional
`record_send(endpoint, datagram)` callable so a caller can count frames or
script losses independently. Feedback never uses this channel. `forward`,
`ingest` and the subscription APIs keep working unchanged, and a short
`forward` datagram is still read by the loopback receiver as its raw bytes.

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
