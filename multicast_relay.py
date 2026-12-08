"""User-space source-specific multicast forwarding to loopback receivers."""
import ipaddress
import socket
import struct
from dataclasses import dataclass

MAX_GROUPS = 32
MAX_ENDPOINTS_PER_GROUP = 8
MAX_SOURCES_PER_FILTER = 8
MAX_SOURCES_PER_SLOT = 128
SLOT_COUNT = 2
DEDUP_WINDOW = 64

# Large loopback record delivery.
RECORD_MIN_BODY = 1025
RECORD_MAX_BODY = 32768
RECORD_CHUNK_SIZE = 1024
RECORD_MAX_ENDPOINTS = 8
RECORD_MAX_OPEN = 32
RECORD_MAX_ID = (1 << 64) - 1
RECORD_MAGIC = b'MCR1'
_RECORD_HEADER = struct.Struct('!4sQBB')
RECORD_HEADER_SIZE = _RECORD_HEADER.size
# Header (14 bytes) plus a full chunk stays well under the 1088-byte cap.
RECORD_MAX_DATAGRAM = RECORD_HEADER_SIZE + RECORD_CHUNK_SIZE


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


def _receiver(value):
    host, port = value
    address = ipaddress.IPv4Address(host)
    if not address.is_loopback or type(port) is not int or not 1 <= port <= 65535:
        raise ValueError('expected an IPv4 loopback receiver and UDP port')
    return str(address), port


def _filter(value):
    try:
        mode, sources = value
    except (TypeError, ValueError):
        raise ValueError('each membership must be a (mode, sources) pair')
    if mode not in ('include', 'exclude'):
        raise ValueError('expected include or exclude')
    parsed = frozenset(_source(item) for item in sources)
    if len(parsed) > MAX_SOURCES_PER_FILTER:
        raise ValueError('a filter may name at most %d sources' % MAX_SOURCES_PER_FILTER)
    return mode, parsed


def _needed(memberships):
    """Sources at least one membership accepts, over the named source universe.

    INCLUDE members contribute their set; EXCLUDE members accept every named
    source they do not list. Sources that no member accepts (excluded by all)
    are never requested from the upstream.
    """
    universe = set()
    for _mode, sources in memberships.values():
        universe.update(sources)
    needed = set()
    for mode, sources in memberships.values():
        if mode == 'include':
            needed.update(sources)
        else:
            needed.update(universe - set(sources))
    return frozenset(needed)


def _allowed(mode, sources, source):
    return (source in sources) if mode == 'include' else (source not in sources)


def _record_chunks(body):
    return (len(body) + RECORD_CHUNK_SIZE - 1) // RECORD_CHUNK_SIZE


def _record_budget(body):
    # One datagram per first-round chunk plus a single repair allowance.
    return _record_chunks(body) + 1


def _record_frame(record_id, index, total, chunk):
    return _RECORD_HEADER.pack(RECORD_MAGIC, record_id, index, total) + chunk


def _parse_record_frame(datagram):
    """Return (record_id, index, total, chunk) or None for a legacy packet."""
    if not isinstance(datagram, (bytes, bytearray)) or \
            len(datagram) < _RECORD_HEADER.size or \
            datagram[:4] != RECORD_MAGIC:
        return None
    _magic, record_id, index, total = _RECORD_HEADER.unpack(
        bytes(datagram[:_RECORD_HEADER.size]))
    if total == 0 or index >= total:
        return None
    return record_id, index, total, bytes(datagram[_RECORD_HEADER.size:])


class RecordReceiver:
    """Reassembles one relay's loopback record datagrams for one endpoint.

    Only the current record is retained: a datagram carrying a new record id
    replaces whatever was buffered before it. Legacy ``forward`` datagrams do
    not carry the record magic and pass through untouched.
    """

    def __init__(self, endpoint):
        self.endpoint = endpoint
        self._record_id = None
        self._total = 0
        self._chunks = {}
        self._ready = False

    def feed(self, datagram):
        """Hand the receiver one datagram read from the real loopback socket."""
        parsed = _parse_record_frame(datagram)
        if parsed is None:
            return
        record_id, index, total, chunk = parsed
        if record_id != self._record_id or total != self._total:
            self._record_id = record_id
            self._total = total
            self._chunks = {}
            self._ready = False
        if not self._ready:
            self._chunks[index] = chunk
            if len(self._chunks) == self._total:
                self._ready = True

    def take(self, record_id):
        """Return the original body bytes once, otherwise ``None``."""
        if record_id != self._record_id or not self._ready \
                or len(self._chunks) != self._total:
            return None
        body = b''.join(self._chunks[i] for i in range(self._total))
        # Only the current record is retained; its completion state survives
        # so the following feedback() still reports a complete body, while a
        # second take() returns None.
        self._chunks = {}
        return body

    def feedback(self, record_id):
        """``()`` when complete, missing chunk indexes, or ``None`` if unknown."""
        if record_id != self._record_id:
            return None
        if self._ready:
            return ()
        return tuple(i for i in range(self._total) if i not in self._chunks)


class _RecordDelivery:
    """Per-destination state of one accepted record."""

    def __init__(self, total, budget):
        self.total = total
        self.attempts_left = budget
        self.confirmed = False
        self.cancelled = False
        self.repair_done = False


class _Record:
    def __init__(self, body):
        self.body = body
        self.total = _record_chunks(body)
        self.budget = _record_budget(body)
        self.deliveries = {}


class _GroupState:
    """Per-group bookkeeping for the managed upstream adapter."""

    def __init__(self):
        # Version of the memberships currently in force.
        self.version = 0
        # version -> {(host, port): (mode, frozenset(IPv4Address))}
        self.snapshots = {0: {}}
        # Most recently requested memberships (candidate while a replacement
        # is in flight, otherwise the live memberships).
        self.memberships = {}
        self.pending = None
        self.slots = [None, None]
        self.largest_id = None
        self.seen = set()

    def add_snapshot(self, memberships):
        # The snapshot is stored without becoming live: the memberships only
        # switch after the upstream confirms the candidate's reception.
        version = max(self.snapshots, default=0) + 1
        self.snapshots[version] = {
            receiver: (mode, frozenset(sources))
            for receiver, (mode, sources) in memberships.items()
        }
        return version

    def drop_version(self, version):
        del self.snapshots[version]

    def activate(self, version):
        self.version = version

    def prune(self):
        for old_version in [v for v in self.snapshots if v != self.version]:
            del self.snapshots[old_version]

    def live_memberships(self):
        return self.snapshots[self.version]


class MulticastRelay:
    def __init__(self, upstream=None, record_send=None):
        self._routes = {}
        self._managed = upstream is not None
        self._upstream = upstream
        self._groups = {}
        self._sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        # Injectable sink called as record_send(endpoint, datagram); the
        # default sends through the real loopback UDP socket.
        self._record_send = record_send
        # record id -> _Record
        self._records = {}
        self._largest_record_id = 0
        # endpoint -> record id it currently owes an acknowledgement for.
        self._endpoint_holds = {}

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def close(self):
        self._sender.close()

    # ------------------------------------------------------------------
    # Legacy membership API (unmanaged mode only)
    # ------------------------------------------------------------------
    def subscribe(self, group, receiver, mode, sources):
        """Replace one receiver's INCLUDE or EXCLUDE filter for a group."""
        if self._managed:
            raise ValueError('managed relays only accept replace_group')
        group = _group(group)
        receiver = _receiver(receiver)
        mode, sources = _filter((mode, sources))
        self._routes.setdefault(group, {})[receiver] = (mode, sources)

    def leave(self, group, receiver):
        if self._managed:
            raise ValueError('managed relays only accept replace_group')
        group = _group(group)
        routes = self._routes.get(group)
        if routes is not None:
            routes.pop(receiver, None)
            if not routes:
                del self._routes[group]

    # ------------------------------------------------------------------
    # Managed membership API
    # ------------------------------------------------------------------
    def replace_group(self, group, memberships):
        """Replace every membership of a group and reconcile the upstream.

        ``memberships`` maps a loopback endpoint to ``(mode, sources)``; an
        empty mapping clears the group. Returns ``applied`` once the new
        memberships are live and every upstream slot is reconciled,
        ``rejected`` when the upstream declined a change before the switch
        (old memberships stay live), or ``cleanup_pending`` when the new
        memberships are live but a post-switch slot release was declined.
        """
        if not self._managed:
            raise ValueError('replace_group requires an upstream adapter')
        group = _group(group)
        candidate = self._validate_memberships(memberships)
        state = self._groups.get(group)
        if state is None:
            if not memberships:
                return 'applied'
            if len(self._groups) >= MAX_GROUPS:
                raise ValueError('at most %d groups may be managed' % MAX_GROUPS)
            state = _GroupState()
            self._groups[group] = state

        if state.pending is not None:
            if state.pending['target'] != candidate:
                return 'rejected'
            return self._reconcile(group, state)

        if candidate == state.memberships and \
                self._slots_satisfy(state, _needed(candidate)):
            return 'applied'

        old = state.live_memberships()
        candidate_version = state.add_snapshot(candidate)
        state.pending = {
            'target': candidate,
            'candidate_version': candidate_version,
            'old': old,
            'old_needed': _needed(old),
            'new_needed': _needed(candidate),
            'switched': False,
        }
        return self._reconcile(group, state)

    def _reject(self, state):
        """Roll back a replacement that was refused before the switch."""
        pending = state.pending
        if pending is not None and not pending['switched']:
            state.drop_version(pending['candidate_version'])
            state.memberships = state.live_memberships()
            state.pending = None
        return 'rejected'

    def _validate_memberships(self, memberships):
        if not isinstance(memberships, dict):
            raise ValueError('memberships must be a mapping of endpoint to filter')
        if len(memberships) > MAX_ENDPOINTS_PER_GROUP:
            raise ValueError('a group may have at most %d endpoints'
                             % MAX_ENDPOINTS_PER_GROUP)
        parsed = {}
        for receiver, filter_value in memberships.items():
            parsed[_receiver(receiver)] = _filter(filter_value)
        return parsed

    def _slots_satisfy(self, state, needed):
        covered = set()
        for selector in state.slots:
            if selector is not None:
                covered.update(selector[1])
        return needed <= covered

    def _slot_selector(self, sources):
        if len(sources) > MAX_SOURCES_PER_SLOT:
            raise ValueError('an upstream slot may select at most %d sources'
                             % MAX_SOURCES_PER_SLOT)
        return 'include', frozenset(sources)

    def _program(self, group, state, slot, sources):
        """Program one slot, returning True when the adapter applied it."""
        selector = None if sources is None else self._slot_selector(sources)
        applied = self._upstream.program(str(group), slot, selector)
        if applied:
            state.slots[slot] = selector
        return applied

    def _reconcile(self, group, state):
        pending = state.pending
        old_needed, new_needed = pending['old_needed'], pending['new_needed']
        active = state.slots

        # Phase 1: keep every old requirement covered while the candidate
        # requirements are confirmed by the upstream. No membership switch
        # has happened yet, so callbacks still filter against old members.
        if not self._slots_satisfy(state, old_needed | new_needed):
            reuse = set()
            for selector in active:
                if selector is not None:
                    reuse.update(selector[1])
            additions = (old_needed | new_needed) - reuse
            if additions:
                free = next((i for i in range(SLOT_COUNT)
                             if active[i] is None), None)
                if free is None:
                    return self._reject(state)
                if not self._program(group, state, free, additions):
                    return self._reject(state)

        # Phase 2: the candidate reception is confirmed. Switch memberships;
        # callbacks from here on filter against the new version.
        if not pending['switched']:
            state.memberships = pending['target']
            state.activate(pending['candidate_version'])
            pending['switched'] = True

        # Phase 3: narrow the slots to exactly the still-required sources.
        if not new_needed:
            for slot in range(SLOT_COUNT):
                if state.slots[slot] is not None and \
                        not self._program(group, state, slot, None):
                    return 'cleanup_pending'
        else:
            keep = next((i for i in range(SLOT_COUNT)
                         if state.slots[i] is not None
                         and new_needed <= state.slots[i][1]), None)
            if keep is None:
                keep = 0
                if not self._program(group, state, keep, new_needed):
                    return 'cleanup_pending'
            for slot in range(SLOT_COUNT):
                if slot != keep and state.slots[slot] is not None and \
                        not self._program(group, state, slot, None):
                    return 'cleanup_pending'
            if state.slots[keep][1] != new_needed and \
                    not self._program(group, state, keep, new_needed):
                return 'cleanup_pending'

        # Stable: one group occupies at most one slot, selecting exactly the
        # sources a current member needs (or no slots when nothing is needed).
        state.pending = None
        state.prune()
        if not state.memberships:
            # A fully cleared group forgets its dedup window and slots.
            del self._groups[group]
        return 'applied'

    # ------------------------------------------------------------------
    # Ingress
    # ------------------------------------------------------------------
    def forward(self, group, source, payload):
        """Send original payload bytes to every receiver matching the source."""
        group, source = _group(group), _source(source)
        if not isinstance(payload, bytes) or len(payload) > 65507:
            raise ValueError('expected a UDP payload of at most 65507 bytes')
        if self._sender.fileno() < 0:
            raise ValueError('relay is closed')
        memberships = self._live_memberships(group)
        deliveries = []
        for receiver, (mode, sources) in sorted(memberships.items()):
            if _allowed(mode, sources, source):
                deliveries.append(self._deliver(receiver, payload))
        return tuple(deliveries)

    def ingest(self, group, source, payload, packet_id):
        """Upstream ingress with per-group duplicate suppression.

        Only the first arrival of a packet inside the recent 64-id window is
        forwarded under the memberships current at this callback. Repeats and
        callbacks older than the window return an empty tuple. A packet that
        matched nobody can never be re-delivered by a later duplicate.
        """
        group, source = _group(group), _source(source)
        if not isinstance(payload, bytes) or len(payload) > 65507:
            raise ValueError('expected a UDP payload of at most 65507 bytes')
        if type(packet_id) is not int or packet_id < 0:
            raise ValueError('packet_id must be a non-negative integer')
        if self._sender.fileno() < 0:
            raise ValueError('relay is closed')
        state = self._groups.get(group)
        if state is None:
            return ()
        if state.largest_id is not None and \
                packet_id < state.largest_id - DEDUP_WINDOW + 1:
            return ()
        if packet_id in state.seen:
            return ()
        if state.largest_id is None or packet_id > state.largest_id:
            state.largest_id = packet_id
            floor = packet_id - DEDUP_WINDOW + 1
            state.seen = {i for i in state.seen if i >= floor}
        state.seen.add(packet_id)

        deliveries = []
        for receiver, (mode, sources) in sorted(state.live_memberships().items()):
            if _allowed(mode, sources, source):
                deliveries.append(self._deliver(receiver, payload))
        return tuple(deliveries)

    def _deliver(self, receiver, payload):
        try:
            self._sender.sendto(payload, receiver)
        except OSError as exc:
            return Delivery(receiver, str(exc))
        return Delivery(receiver)

    # ------------------------------------------------------------------
    # Large loopback record delivery
    # ------------------------------------------------------------------
    def _live_memberships(self, group):
        if not self._managed:
            return self._routes.get(group, {})
        state = self._groups.get(group)
        if state is None:
            return {}
        return state.live_memberships()

    def offer_record(self, group, source, record_id, body):
        """Offer one large record to the receivers currently matching source.

        Returns ``accepted`` (first round sent, destinations frozen),
        ``no_receivers`` (no matching endpoint) or ``busy`` (a matched
        endpoint already holds an unacknowledged record, or the relay already
        holds 32 open records). Rejections send nothing and consume no id.
        """
        group = _group(group)
        source = _source(source)
        if type(record_id) is not int or not 1 <= record_id <= RECORD_MAX_ID:
            raise ValueError('record_id must be a positive unsigned 64-bit int')
        if record_id <= self._largest_record_id:
            raise ValueError('record_id must exceed the largest accepted id')
        if not isinstance(body, bytes) or \
                not RECORD_MIN_BODY <= len(body) <= RECORD_MAX_BODY:
            raise ValueError(
                'record body must be %d-%d bytes'
                % (RECORD_MIN_BODY, RECORD_MAX_BODY))
        if self._sender.fileno() < 0:
            raise ValueError('relay is closed')

        receivers = [
            receiver for receiver, (mode, sources)
            in sorted(self._live_memberships(group).items())
            if _allowed(mode, sources, source)
        ]
        if not receivers:
            return 'no_receivers'
        if len(receivers) > RECORD_MAX_ENDPOINTS:
            raise ValueError('a record may target at most %d endpoints'
                             % RECORD_MAX_ENDPOINTS)
        if any(receiver in self._endpoint_holds for receiver in receivers):
            return 'busy'
        if len(self._records) >= RECORD_MAX_OPEN:
            return 'busy'

        record = _Record(body)
        for receiver in receivers:
            record.deliveries[receiver] = _RecordDelivery(
                record.total, record.budget)
        self._records[record_id] = record
        self._largest_record_id = record_id
        for receiver in receivers:
            self._endpoint_holds[receiver] = record_id
            self._record_round(record_id, record, receiver,
                               range(record.total))
        return 'accepted'

    def _record_emit(self, endpoint, record_id, index, total, chunk):
        datagram = _record_frame(record_id, index, total, chunk)
        if self._record_send is not None:
            self._record_send(endpoint, datagram)
        else:
            self._sender.sendto(datagram, endpoint)

    def _record_round(self, record_id, record, endpoint, indexes):
        """Send one datagram per chunk index, charging the delivery budget."""
        delivery = record.deliveries[endpoint]
        body, total = record.body, record.total
        for index in indexes:
            if delivery.attempts_left <= 0:
                break
            start = index * RECORD_CHUNK_SIZE
            self._record_emit(endpoint, record_id, index, total,
                              body[start:start + RECORD_CHUNK_SIZE])
            delivery.attempts_left -= 1

    def ack_record(self, record_id, endpoint, feedback):
        """Process one endpoint's trusted feedback for one record.

        Returns ``confirmed`` (body complete; only this endpoint's hold is
        released), ``pending`` (at most one repair round is sent) or
        ``ignored`` (unknown/stale feedback; nothing is sent or released).
        """
        record = self._records.get(record_id)
        if record is None:
            return 'ignored'
        delivery = record.deliveries.get(endpoint)
        if delivery is None or delivery.confirmed or delivery.cancelled:
            return 'ignored'
        if feedback is None:
            return 'ignored'
        try:
            iterator = iter(feedback)
        except TypeError:
            return 'ignored'
        missing = tuple(sorted({
            index for index in iterator
            if type(index) is int and 0 <= index < delivery.total
        }))
        if not missing:
            delivery.confirmed = True
            del record.deliveries[endpoint]
            if self._endpoint_holds.get(endpoint) == record_id:
                del self._endpoint_holds[endpoint]
            if not record.deliveries:
                del self._records[record_id]
            return 'confirmed'
        if delivery.repair_done or delivery.attempts_left <= 0:
            return 'pending'
        delivery.repair_done = True
        # Budget already covers the lost datagram itself; spend what remains,
        # lowest missing indexes first, so any single loss repairs in one
        # round within the ceil(len/1024)+1 datagram allowance.
        self._record_round(record_id, record, endpoint, missing)
        return 'pending'

    def cancel_record(self, record_id):
        """Abandon outstanding deliveries and release every remaining hold."""
        record = self._records.get(record_id)
        if record is None:
            return
        record.cancelled = True
        for endpoint in list(record.deliveries):
            if self._endpoint_holds.get(endpoint) == record_id:
                del self._endpoint_holds[endpoint]
        del self._records[record_id]
