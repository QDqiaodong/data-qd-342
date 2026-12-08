"""User-space source-specific multicast forwarding to loopback receivers."""
import ipaddress
import socket
from dataclasses import dataclass

MAX_GROUPS = 32
MAX_ENDPOINTS_PER_GROUP = 8
MAX_SOURCES_PER_FILTER = 8
MAX_SOURCES_PER_SLOT = 128
SLOT_COUNT = 2
DEDUP_WINDOW = 64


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
    def __init__(self, upstream=None):
        self._routes = {}
        self._managed = upstream is not None
        self._upstream = upstream
        self._groups = {}
        self._sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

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
        if not self._managed:
            memberships = self._routes.get(group, {})
        else:
            state = self._groups.get(group)
            if state is None:
                return ()
            memberships = state.live_memberships()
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
