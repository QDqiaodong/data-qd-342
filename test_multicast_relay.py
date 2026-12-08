import socket
import unittest

from multicast_relay import (
    MulticastRelay,
    RecordReceiver,
    _record_budget,
    _record_chunks,
)
import ipaddress

GROUP = '239.4.2.1'
GROUP2 = '239.4.2.2'
# Synthetic sources: documentation-range IPv4 unicast stand-ins for a..e.
A, B, C, D, E = ('192.0.2.%d' % i for i in (1, 2, 3, 4, 5))
GROUP_ADDR = ipaddress.IPv4Address(GROUP)


class ScriptedUpstream:
    """Local adapter whose program() replies and callbacks are scripted."""

    def __init__(self, relay=None, auto_accept=False):
        self.relay = relay
        self.calls = []
        self.script = []
        self.ingested = []
        self.auto_accept = auto_accept

    def program(self, group, slot, selector):
        self.calls.append((slot, None if selector is None
                           else (selector[0], frozenset(selector[1]))))
        if self.auto_accept:
            return True
        applied, injections = self.script.pop(0)
        for source, payload, packet_id in injections:
            self.ingested.append((source, packet_id))
            self.relay.ingest(group, source, payload, packet_id)
        return applied

    def live_sources(self, state):
        sources = set()
        for selector in state.slots:
            if selector is not None:
                sources.update(str(address) for address in selector[1])
        return sources

    def live_slot_count(self, state):
        return sum(selector is not None for selector in state.slots)


class ManagedRelayTests(unittest.TestCase):
    def listener(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(sock.close)
        sock.bind(('127.0.0.1', 0))
        sock.settimeout(1)
        return sock

    def drain(self, *socks):
        received = {}
        for sock in socks:
            sock.setblocking(False)
            packets = []
            try:
                while True:
                    packets.append(sock.recv(4096))
            except BlockingIOError:
                pass
            received[sock] = packets
        return received

    def test_legacy_behavior_without_upstream(self):
        selected, other = '192.0.2.10', '192.0.2.11'
        included, excluded = self.listener(), self.listener()
        with MulticastRelay() as relay:
            relay.subscribe(GROUP, included.getsockname(), 'include', [selected])
            relay.subscribe(GROUP, excluded.getsockname(), 'exclude', [selected])
            self.assertEqual(len(relay.forward(GROUP, selected, b'only included')), 1)
            self.assertEqual(len(relay.forward(GROUP, other, b'only excluded')), 1)
            self.assertEqual(included.recv(64), b'only included')
            self.assertEqual(excluded.recv(64), b'only excluded')
            relay.leave(GROUP, included.getsockname())
            self.assertEqual(relay.forward(GROUP, selected, b'after leave'), ())

    def test_managed_mode_rejects_legacy_membership_calls(self):
        with MulticastRelay(ScriptedUpstream()) as relay:
            with self.assertRaises(ValueError):
                relay.subscribe(GROUP, ('127.0.0.1', 9000), 'include', [A])
            with self.assertRaises(ValueError):
                relay.leave(GROUP, ('127.0.0.1', 9000))
        with MulticastRelay() as relay:
            with self.assertRaises(ValueError):
                relay.replace_group(GROUP, {})

    def test_invalid_whole_group_change_raises_before_upstream(self):
        upstream = ScriptedUpstream()
        with MulticastRelay(upstream) as relay:
            # exclude[a] needs no source: no upstream call at all.
            self.assertEqual(
                relay.replace_group(GROUP, {('127.0.0.1', 9001): ('exclude', [A])}),
                'applied')
            upstream.calls.clear()
            with self.assertRaises(ValueError):
                relay.replace_group(GROUP,
                                    {('10.0.0.1', 9001): ('include', [A])})
            with self.assertRaises(ValueError):
                relay.replace_group(GROUP,
                                    {('127.0.0.1', 9001): ('bogus', [A])})
            with self.assertRaises(ValueError):
                relay.replace_group(GROUP,
                                    {('127.0.0.1', 9001): ('include', ['224.0.0.2'])})
            self.assertEqual(upstream.calls, [])

    def test_limits(self):
        with MulticastRelay(ScriptedUpstream()) as relay:
            with self.assertRaises(ValueError):
                relay.replace_group(GROUP, {
                    ('127.0.0.1', 9000 + i): ('include', [])
                    for i in range(9)
                })
            with self.assertRaises(ValueError):
                relay.replace_group(GROUP, {
                    ('127.0.0.1', 9001):
                        ('include', ['192.0.2.%d' % i for i in range(1, 10)])
                })

    def test_group_cap(self):
        upstream = ScriptedUpstream(auto_accept=True)
        with MulticastRelay(upstream) as relay:
            for i in range(32):
                group = '239.5.0.%d' % (i + 1)
                self.assertEqual(
                    relay.replace_group(group, {
                        ('127.0.0.1', 10000 + i): ('include', [A])}),
                    'applied')
            with self.assertRaises(ValueError):
                relay.replace_group('239.5.1.1',
                                    {('127.0.0.1', 11000): ('include', [A])})

    def test_full_replacement_handshake(self):
        r1, r2, r3 = self.listener(), self.listener(), self.listener()
        e1, e2, e3 = (r.getsockname() for r in (r1, r2, r3))
        upstream = ScriptedUpstream()
        relay = MulticastRelay(upstream)
        upstream.relay = relay
        self.addCleanup(relay.close)

        old_memberships = {
            e1: ('exclude', [A, B, D, E]),
            e2: ('exclude', [A, C, D, E]),
            e3: ('include', [A]),
        }
        target_memberships = {
            e1: ('include', [D]),
            e3: ('include', [C]),
        }

        # ---- initial programming: upstream must exclude only d, e ---------
        # needed over {a..e} = {a, b, c}; one slot carries all three.
        upstream.script.append((True, []))
        self.assertEqual(relay.replace_group(GROUP, old_memberships), 'applied')
        state = relay._groups[GROUP_ADDR]
        self.assertEqual(upstream.live_sources(state), {A, B, C})
        self.assertEqual(upstream.live_slot_count(state), 1)

        # Old delivery semantics with trusted ingress through forward().
        self.assertEqual(
            {d.receiver for d in relay.forward(GROUP, A, b'pa')}, {e3})
        self.assertEqual(
            {d.receiver for d in relay.forward(GROUP, B, b'pb')}, {e2})
        self.assertEqual(
            {d.receiver for d in relay.forward(GROUP, C, b'pc')}, {e1})
        seen = self.drain(r1, r2, r3)
        self.assertEqual(seen[r1], [b'pc'])
        self.assertEqual(seen[r2], [b'pb'])
        self.assertEqual(seen[r3], [b'pa'])

        # ---- first target attempt: refuse the change ----------------------
        upstream.script.append((False, []))
        self.assertEqual(relay.replace_group(GROUP, target_memberships),
                         'rejected')
        # Old memberships still in force; upstream unchanged.
        self.assertEqual(upstream.live_sources(state), {A, B, C})
        self.assertEqual(
            {d.receiver for d in relay.forward(GROUP, A, b'pa2')}, {e3})
        self.assertEqual(
            {d.receiver for d in relay.forward(GROUP, B, b'pb2')}, {e2})
        self.assertEqual(
            {d.receiver for d in relay.forward(GROUP, C, b'pc2')}, {e1})
        self.assertEqual(relay.forward(GROUP, D, b'pd'), ())
        self.drain(r1, r2, r3)

        # ---- retry: confirm candidate, injecting packets in the callback ---
        # Before the switch old members still deliver; d must not be sent
        # early; e is never requested from the upstream at all.
        injections = [
            (A, b'pa3', 10),
            (B, b'pb3', 11),
            (C, b'pc3', 12),
            (D, b'pd3', 13),
        ]
        upstream.script.append((True, injections))   # program slot 1 with {d}
        upstream.script.append((False, []))          # narrow slot 0 refused
        self.assertEqual(relay.replace_group(GROUP, target_memberships),
                         'cleanup_pending')
        seen = self.drain(r1, r2, r3)
        self.assertEqual(seen[r1], [b'pc3'])       # old rule: c -> r1
        self.assertEqual(seen[r2], [b'pb3'])       # old rule: b -> r2
        self.assertEqual(seen[r3], [b'pa3'])       # old rule: a -> r3
        self.assertNotIn(b'pd3', seen[r1])         # d not delivered early
        self.assertTrue(all(src != E for src, _id in upstream.ingested))

        # Upstream now receives old + candidate requirements.
        self.assertEqual(upstream.live_sources(state), {A, B, C, D})

        # Post-switch: d reaches r1, c is re-routed to r3, a/b stop.
        self.assertEqual(
            {d.receiver for d in relay.forward(GROUP, D, b'pd4')}, {e1})
        self.assertEqual(
            {d.receiver for d in relay.forward(GROUP, C, b'pc4')}, {e3})
        self.assertEqual(relay.forward(GROUP, A, b'pa4'), ())
        self.assertEqual(relay.forward(GROUP, B, b'pb4'), ())
        seen = self.drain(r1, r2, r3)
        self.assertEqual(seen[r1], [b'pd4'])
        self.assertEqual(seen[r2], [])
        self.assertEqual(seen[r3], [b'pc4'])

        # A late duplicate of old c (same packet_id) must not reach r3 now.
        self.assertEqual(relay.ingest(GROUP, C, b'pc3', 12), ())
        self.assertEqual(self.drain(r1, r2, r3)[r3], [])

        # A different target while cleanup is unfinished is rejected.
        self.assertEqual(
            relay.replace_group(GROUP, {e2: ('include', [B])}), 'rejected')

        # ---- retry cleanup: same target, one refusal then success ---------
        upstream.script.append((False, []))
        self.assertEqual(relay.replace_group(GROUP, target_memberships),
                         'cleanup_pending')
        upstream.script.append((True, []))   # narrow slot 0 to {c, d}
        upstream.script.append((True, []))   # release slot 1
        self.assertEqual(relay.replace_group(GROUP, target_memberships),
                         'applied')
        self.assertEqual(upstream.live_sources(state), {C, D})
        self.assertEqual(upstream.live_slot_count(state), 1)
        self.assertEqual(upstream.script, [])

        # Packet identity: same source and body, different ids are distinct.
        first = relay.ingest(GROUP, C, b'same', 500)
        second = relay.ingest(GROUP, C, b'same', 501)
        repeat = relay.ingest(GROUP, C, b'same', 500)
        self.assertEqual([d.receiver for d in first], [e3])
        self.assertEqual([d.receiver for d in second], [e3])
        self.assertEqual(repeat, ())
        self.assertEqual(self.drain(r3)[r3], [b'same', b'same'])

        # Out-of-window ids are dropped even when never seen before.
        self.assertEqual(relay.ingest(GROUP, C, b'old', 500 - 64), ())
        self.assertEqual(self.drain(r3)[r3], [])

        # A first copy that matched nobody can never be re-delivered by a
        # later membership change.
        ghost = relay.ingest(GROUP, A, b'ghost', 700)  # a matches nobody now
        self.assertEqual(ghost, ())
        upstream.script.append((True, []))   # narrow slot 0 to {a}
        upstream.script.append((True, []))   # release slot 1
        self.assertEqual(
            relay.replace_group(GROUP, {e3: ('include', [A])}), 'applied')
        self.assertEqual(relay.ingest(GROUP, A, b'ghost', 700), ())
        self.assertEqual(self.drain(r3)[r3], [])

        # ---- clear the group: slot released, no deliveries ----------------
        upstream.script.append((True, []))
        self.assertEqual(relay.replace_group(GROUP, {}), 'applied')
        self.assertNotIn(GROUP_ADDR, relay._groups)
        self.assertEqual(relay.ingest(GROUP, C, b'after clear', 900), ())
        self.assertEqual(relay.forward(GROUP, C, b'after clear'), ())
        self.assertEqual(self.drain(r1, r2, r3)[r3], [])
        self.assertEqual(upstream.script, [])

        # Every programmed slot selector stayed within the slot source cap.
        for _slot, selector in upstream.calls:
            if selector is not None:
                self.assertEqual(selector[0], 'include')
                self.assertLessEqual(len(selector[1]), 128)

    def test_window_reset_after_full_clear(self):
        listener = self.listener()
        endpoint = listener.getsockname()
        upstream = ScriptedUpstream()
        relay = MulticastRelay(upstream)
        upstream.relay = relay
        self.addCleanup(relay.close)
        upstream.script += [(True, []), (True, [])]
        relay.replace_group(GROUP, {endpoint: ('include', [C])})
        relay.ingest(GROUP, C, b'one', 10)
        relay.replace_group(GROUP, {})
        # Re-create: the old id is new again because the window was reset.
        upstream.script += [(True, []), (True, [])]
        relay.replace_group(GROUP, {endpoint: ('include', [C])})
        redelivered = relay.ingest(GROUP, C, b'one', 10)
        self.assertEqual([d.receiver for d in redelivered], [endpoint])
        self.assertEqual(listener.recv(64), b'one')

    def test_dedup_window_and_out_of_order_arrivals(self):
        listener = self.listener()
        endpoint = listener.getsockname()
        upstream = ScriptedUpstream(auto_accept=True)
        relay = MulticastRelay(upstream)
        upstream.relay = relay
        self.addCleanup(relay.close)
        relay.replace_group(GROUP, {endpoint: ('include', [C])})

        # Out-of-order arrival within the window is still a first delivery.
        self.assertEqual(len(relay.ingest(GROUP, C, b'id5', 5)), 1)
        self.assertEqual(len(relay.ingest(GROUP, C, b'id2', 2)), 1)
        self.assertEqual(relay.ingest(GROUP, C, b'id5-again', 5), ())
        self.assertEqual(listener.recv(64), b'id5')
        self.assertEqual(listener.recv(64), b'id2')

        # Largest id 65: ids >= 2 are inside the 64-id window [2, 65].
        relay.ingest(GROUP, C, b'id65', 65)
        self.assertEqual(relay.ingest(GROUP, C, b'id2-again', 2), ())
        self.assertEqual(len(relay.ingest(GROUP, C, b'id3', 3)), 1)
        # id 1 is now older than the window: suppressed even unseen.
        self.assertEqual(relay.ingest(GROUP, C, b'id1-late', 1), ())

    def test_false_program_preserves_slot_and_retry_completes(self):
        listener = self.listener()
        endpoint = listener.getsockname()
        upstream = ScriptedUpstream()
        relay = MulticastRelay(upstream)
        upstream.relay = relay
        self.addCleanup(relay.close)

        upstream.script.append((True, []))
        relay.replace_group(GROUP, {endpoint: ('include', [A, B])})
        state = relay._groups[GROUP_ADDR]
        first_selector = state.slots[0]
        self.assertEqual(first_selector[1],
                         {ipaddress.IPv4Address(A), ipaddress.IPv4Address(B)})

        # The adapter keeps the old selector when program() returns False.
        upstream.script.append((False, []))
        self.assertEqual(
            relay.replace_group(GROUP, {endpoint: ('include', [A])}),
            'cleanup_pending')
        self.assertIs(state.slots[0], first_selector)

        upstream.script.append((True, []))
        self.assertEqual(
            relay.replace_group(GROUP, {endpoint: ('include', [A])}),
            'applied')
        self.assertEqual(upstream.live_sources(state), {A})
        self.assertEqual(upstream.live_slot_count(state), 1)
        self.assertEqual(upstream.script, [])

    def test_duplicate_across_slots_uses_same_packet_id(self):
        listener = self.listener()
        endpoint = listener.getsockname()
        upstream = ScriptedUpstream()
        relay = MulticastRelay(upstream)
        upstream.relay = relay
        self.addCleanup(relay.close)

        old = {endpoint: ('include', [A])}
        target = {endpoint: ('include', [A, B])}
        upstream.script.append((True, []))               # slot 0 = {a}
        relay.replace_group(GROUP, old)

        # Two slots are live while the replacement waits on cleanup.
        upstream.script.append((True, []))               # slot 1 = {b}
        upstream.script.append((False, []))              # narrow refused
        self.assertEqual(relay.replace_group(GROUP, target),
                         'cleanup_pending')

        # The same packet_id arriving on both slots is delivered only once.
        first = relay.ingest(GROUP, A, b'once', 7)
        second = relay.ingest(GROUP, A, b'once', 7)
        self.assertEqual(len(first), 1)
        self.assertEqual(second, ())
        self.assertEqual(listener.recv(64), b'once')


class _DropSender:
    """record_send shim: real loopback sends with scripted frame drops."""

    def __init__(self, sock, drops=()):
        self._sock = sock
        # set((endpoint, record_id, index)) to swallow
        self.drops = set(drops)
        self.sent = []

    def __call__(self, endpoint, datagram):
        parsed = datagram[4:14]
        rid, index, _total = (int.from_bytes(parsed[0:8], 'big'),
                              parsed[8], parsed[9])
        self.sent.append((endpoint, rid, index, len(datagram)))
        if (endpoint, rid, index) in self.drops:
            self.drops.discard((endpoint, rid, index))
            return
        self._sock.sendto(datagram, endpoint)


class _CountingSender:
    def __init__(self, sock=None):
        self._sock = sock
        self.sent = []

    def __call__(self, endpoint, datagram):
        rid = int.from_bytes(datagram[4:12], 'big')
        self.sent.append((endpoint, rid, datagram[12], len(datagram)))
        if self._sock is not None:
            self._sock.sendto(datagram, endpoint)


def _body(record_id, size):
    return bytes((record_id * 7 + i) % 256 for i in range(size))


def _drain(sock):
    sock.setblocking(False)
    packets = []
    try:
        while True:
            packets.append(sock.recv(4096))
    except BlockingIOError:
        pass
    return packets


class RecordDeliveryTests(unittest.TestCase):
    def listener(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(sock.close)
        sock.bind(('127.0.0.1', 0))
        sock.settimeout(1)
        return sock

    def test_full_record_lifecycle_with_loss_and_membership_change(self):
        r1, r2 = self.listener(), self.listener()
        e1, e2 = r1.getsockname(), r2.getsockname()
        sender = _DropSender(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        self.addCleanup(sender._sock.close)
        body10 = _body(10, 3071)
        total = _record_chunks(body10)
        self.assertEqual(total, 3)
        self.assertEqual(_record_budget(body10), 4)
        # Different positions lost at the two endpoints.
        sender.drops = {(e1, 10, 0), (e2, 10, 2)}

        with MulticastRelay(record_send=sender) as relay:
            relay.subscribe(GROUP, e1, 'include', [A])
            relay.subscribe(GROUP, e2, 'include', [A])
            relay.subscribe(GROUP2, e1, 'include', [A])
            relay.subscribe(GROUP2, e2, 'include', [A])

            self.assertEqual(
                relay.offer_record(GROUP, A, 10, body10), 'accepted')
            recv1, recv2 = RecordReceiver(e1), RecordReceiver(e2)
            for packet in _drain(r1):
                recv1.feed(packet)
            for packet in _drain(r2):
                recv2.feed(packet)
            # One frame each was lost: nothing complete yet.
            self.assertIsNone(recv1.take(10))
            self.assertIsNone(recv2.take(10))
            self.assertEqual(relay.ack_record(10, e1, recv1.feedback(10)),
                             'pending')
            # r2 leaves the original group before its repair round.
            relay.leave(GROUP, e2)
            self.assertEqual(relay.ack_record(10, e2, recv2.feedback(10)),
                             'pending')

            for packet in _drain(r1):
                recv1.feed(packet)
            for packet in _drain(r2):
                recv2.feed(packet)
            # Each endpoint stays within its own four-datagram budget.
            for endpoint in (e1, e2):
                attempts = [s for s in sender.sent
                           if s[0] == endpoint and s[1] == 10]
                self.assertLessEqual(len(attempts), 4)
                self.assertTrue(all(size <= 1088 for *_, size in attempts))
            self.assertEqual(recv1.take(10), body10)
            self.assertEqual(recv2.take(10), body10)
            # The body is handed out exactly once.
            self.assertIsNone(recv1.take(10))
            self.assertIsNone(recv2.take(10))
            # Feedback after take still reports complete.
            self.assertEqual(recv1.feedback(10), ())
            self.assertEqual(recv2.feedback(10), ())

            # Only r1 confirms; r2 still owes record 10.
            self.assertEqual(
                relay.ack_record(10, e1, recv1.feedback(10)), 'confirmed')

            # The other group still selects both endpoints: r2's hold makes
            # the next offer busy, and no frame may reach either endpoint.
            before = len(sender.sent)
            self.assertEqual(
                relay.offer_record(GROUP2, A, 11, _body(11, 2048)), 'busy')
            self.assertEqual(len(sender.sent), before)
            self.assertEqual(_drain(r1), [])
            self.assertEqual(_drain(r2), [])

            # Reusing id 11 on the original group now matches r1 alone (r2
            # left); it is accepted and only r1 receives frames.
            body11 = _body(11, 2048)
            self.assertEqual(
                relay.offer_record(GROUP, A, 11, body11), 'accepted')
            rid11_targets = {s[0] for s in sender.sent if s[1] == 11}
            self.assertEqual(rid11_targets, {e1})
            recv1b = RecordReceiver(e1)
            for packet in _drain(r1):
                recv1b.feed(packet)
            self.assertEqual(recv1b.take(11), body11)

            # Mis-delivered or stale feedback cannot release either hold.
            # r2's record-10 delivery must not be settled by a foreign ack:
            # feed it record-11 feedback (r2 is not a destination of 11),
            # and re-send r1's already-confirmed record-10 ack.
            self.assertEqual(
                relay.ack_record(11, e2, ()), 'ignored')
            self.assertEqual(
                relay.ack_record(10, e1, ()), 'ignored')
            # r2 still holds record 10; GROUP2 remains blocked.
            self.assertEqual(
                relay.offer_record(GROUP2, A, 12, _body(12, 1025)), 'busy')
            # Re-sending r1's confirmation for record 10 after accepting 11
            # changes nothing about r1's current hold (record 11).
            self.assertEqual(
                relay.ack_record(10, e1, recv1.feedback(10)), 'ignored')
            self.assertEqual(
                relay.offer_record(GROUP2, A, 12, _body(12, 1025)), 'busy')

            # Settle every debt: r2 completes record 10, r1 confirms 11.
            self.assertEqual(
                relay.ack_record(10, e2, recv2.feedback(10)), 'confirmed')
            self.assertEqual(
                relay.ack_record(11, e1, recv1b.feedback(11)), 'confirmed')
            self.assertEqual(relay._endpoint_holds, {})

            body12 = _body(12, 1500)
            self.assertEqual(
                relay.offer_record(GROUP2, A, 12, body12), 'accepted')
            targets = {s[0] for s in sender.sent if s[1] == 12}
            self.assertEqual(targets, {e1, e2})
            for sock, endpoint in ((r1, e1), (r2, e2)):
                receiver = RecordReceiver(endpoint)
                for packet in _drain(sock):
                    receiver.feed(packet)
                self.assertEqual(receiver.take(12), body12)
                self.assertEqual(
                    relay.ack_record(12, endpoint, receiver.feedback(12)),
                    'confirmed')

            # Legacy forwarding still delivers raw bytes on the same sockets.
            self.assertEqual(
                len(relay.forward(GROUP, A, b'short legacy datagram')), 1)
            self.assertEqual(r1.recv(128), b'short legacy datagram')
            self.assertEqual(_drain(r2), [])

    def test_budget_repairs_any_single_loss_with_two_rounds(self):
        listener = self.listener()
        endpoint = listener.getsockname()
        for lost in range(3):
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.addCleanup(sock.close)
            sender = _DropSender(sock, {(endpoint, 20, lost)})
            with MulticastRelay(record_send=sender) as relay:
                relay.subscribe(GROUP, endpoint, 'include', [A])
                body = _body(20, 3071)
                self.assertEqual(relay.offer_record(GROUP, A, 20, body),
                                 'accepted')
                receiver = RecordReceiver(endpoint)
                for packet in _drain(listener):
                    receiver.feed(packet)
                self.assertIsNone(receiver.take(20))
                self.assertEqual(
                    relay.ack_record(20, endpoint, receiver.feedback(20)),
                    'pending')
                for packet in _drain(listener):
                    receiver.feed(packet)
                self.assertEqual(receiver.take(20), body)
                self.assertEqual(
                    relay.ack_record(20, endpoint, receiver.feedback(20)),
                    'confirmed')
                attempts = [s for s in sender.sent if s[1] == 20]
                self.assertEqual(len(attempts), 4)

    def test_only_one_repair_round_even_when_repair_is_lost(self):
        listener = self.listener()
        endpoint = listener.getsockname()
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(sock.close)
        sender = _DropSender(sock)
        with MulticastRelay(record_send=sender) as relay:
            relay.subscribe(GROUP, endpoint, 'include', [A])
            body = _body(30, 3071)
            self.assertEqual(relay.offer_record(GROUP, A, 30, body),
                             'accepted')
            receiver = RecordReceiver(endpoint)
            for packet in _drain(listener):
                receiver.feed(packet)
            # Lose chunk 1 initially, then lose its repair datagram too.
            sender.drops.add((endpoint, 30, 1))
            self.assertEqual(
                relay.ack_record(30, endpoint, (1,)), 'pending')
            repair_attempts = len(sender.sent)
            self.assertEqual(
                relay.ack_record(30, endpoint, (1,)), 'pending')
            # No further datagram: the single repair round was already used.
            self.assertEqual(len(sender.sent), repair_attempts)
            self.assertLessEqual(
                len([s for s in sender.sent if s[1] == 30]), 4)

    def test_no_receivers_sends_nothing_and_keeps_id_free(self):
        listener = self.listener()
        endpoint = listener.getsockname()
        sender = _CountingSender()
        with MulticastRelay(record_send=sender) as relay:
            relay.subscribe(GROUP, endpoint, 'include', [A])
            self.assertEqual(
                relay.offer_record(GROUP, B, 40, _body(40, 1025)),
                'no_receivers')
            self.assertEqual(sender.sent, [])
            # Rejected attempt consumed no id: 40 is still acceptable.
            self.assertEqual(
                relay.offer_record(GROUP, A, 40, _body(40, 1025)),
                'accepted')

    def test_endpoint_hold_is_cross_group(self):
        listener = self.listener()
        endpoint = listener.getsockname()
        sender = _CountingSender()
        with MulticastRelay(record_send=sender) as relay:
            relay.subscribe(GROUP, endpoint, 'include', [A])
            relay.subscribe(GROUP2, endpoint, 'include', [A])
            self.assertEqual(
                relay.offer_record(GROUP, A, 50, _body(50, 1025)),
                'accepted')
            self.assertEqual(
                relay.offer_record(GROUP2, A, 51, _body(51, 1025)), 'busy')

    def test_cancel_releases_holds_and_is_idempotent(self):
        r1, r2 = self.listener(), self.listener()
        e1, e2 = r1.getsockname(), r2.getsockname()
        sender = _CountingSender()
        with MulticastRelay(record_send=sender) as relay:
            relay.subscribe(GROUP, e1, 'include', [A])
            relay.subscribe(GROUP, e2, 'include', [A])
            self.assertEqual(
                relay.offer_record(GROUP, A, 60, _body(60, 1025)),
                'accepted')
            relay.cancel_record(60)
            relay.cancel_record(60)
            # Feedback after cancellation is ignored and sends nothing.
            before = len(sender.sent)
            self.assertEqual(relay.ack_record(60, e1, ()), 'ignored')
            self.assertEqual(len(sender.sent), before)
            self.assertEqual(relay._endpoint_holds, {})
            self.assertEqual(
                relay.offer_record(GROUP, A, 61, _body(61, 1025)),
                'accepted')

    def test_open_record_cap_is_32(self):
        sender = _CountingSender()
        with MulticastRelay(record_send=sender) as relay:
            for i in range(32):
                group = '239.6.0.%d' % (i + 1)
                endpoint = ('127.0.0.1', 12000 + i)
                relay.subscribe(group, endpoint, 'include', [A])
                self.assertEqual(
                    relay.offer_record(group, A, 70 + i, _body(i, 1025)),
                    'accepted')
            endpoint = ('127.0.0.1', 13000)
            relay.subscribe(GROUP, endpoint, 'include', [A])
            self.assertEqual(
                relay.offer_record(GROUP, A, 200, _body(200, 1025)), 'busy')
            relay.cancel_record(76)
            self.assertEqual(
                relay.offer_record(GROUP, A, 200, _body(200, 1025)),
                'accepted')

    def test_more_than_eight_receivers_raises(self):
        sender = _CountingSender()
        with MulticastRelay(record_send=sender) as relay:
            for i in range(9):
                relay.subscribe(GROUP, ('127.0.0.1', 14000 + i),
                                'include', [A])
            with self.assertRaises(ValueError):
                relay.offer_record(GROUP, A, 80, _body(80, 1025))
            self.assertEqual(sender.sent, [])

    def test_invalid_offer_arguments(self):
        listener = self.listener()
        endpoint = listener.getsockname()
        with MulticastRelay() as relay:
            relay.subscribe(GROUP, endpoint, 'include', [A])
            for bad_id in (0, -1, 2 ** 64, 1.5, '10', True):
                with self.assertRaises(ValueError):
                    relay.offer_record(GROUP, A, bad_id, _body(1, 1025))
            with self.assertRaises(ValueError):
                relay.offer_record(GROUP, A, 10, b'x' * 1024)
            with self.assertRaises(ValueError):
                relay.offer_record(GROUP, A, 10, b'x' * 32769)
            with self.assertRaises(ValueError):
                relay.offer_record(GROUP, A, 10, bytearray(1025))
            with self.assertRaises(ValueError):
                relay.offer_record('127.0.0.1', A, 10, _body(10, 1025))
            with self.assertRaises(ValueError):
                relay.offer_record(GROUP, '224.0.0.1', 10, _body(10, 1025))
            self.assertEqual(
                relay.offer_record(GROUP, A, 10, _body(10, 1025)),
                'accepted')
            for bad_id in (10, 9, 1):
                with self.assertRaises(ValueError):
                    relay.offer_record(GROUP, A, bad_id, _body(bad_id, 1025))

    def test_ack_ignored_for_unknown_record_or_endpoint(self):
        listener = self.listener()
        endpoint = listener.getsockname()
        other = ('127.0.0.1', 15000)
        with MulticastRelay() as relay:
            relay.subscribe(GROUP, endpoint, 'include', [A])
            relay.offer_record(GROUP, A, 90, _body(90, 1025))
            self.assertEqual(relay.ack_record(91, endpoint, ()), 'ignored')
            self.assertEqual(relay.ack_record(90, other, ()), 'ignored')
            self.assertEqual(relay.ack_record(90, endpoint, None),
                             'ignored')
            # Non-iterable feedback is ignored, not a TypeError, and the hold
            # stays in place.
            self.assertEqual(relay.ack_record(90, endpoint, 7), 'ignored')
            # Holds untouched: a second offer to the same endpoint is busy.
            self.assertEqual(
                relay.offer_record(GROUP, A, 91, _body(91, 1025)), 'busy')

    def test_default_sender_uses_real_loopback_socket(self):
        listener = self.listener()
        endpoint = listener.getsockname()
        with MulticastRelay() as relay:
            relay.subscribe(GROUP, endpoint, 'include', [A])
            body = _body(95, 1280)
            self.assertEqual(relay.offer_record(GROUP, A, 95, body),
                             'accepted')
            receiver = RecordReceiver(endpoint)
            for packet in _drain(listener):
                receiver.feed(packet)
            self.assertEqual(receiver.take(95), body)

    def test_managed_relay_offers_against_live_memberships(self):
        listener = self.listener()
        endpoint = listener.getsockname()
        upstream = ScriptedUpstream(auto_accept=True)
        relay = MulticastRelay(upstream)
        upstream.relay = relay
        self.addCleanup(relay.close)
        self.assertEqual(
            relay.replace_group(GROUP, {endpoint: ('include', [A])}),
            'applied')
        self.assertEqual(
            relay.offer_record(GROUP, B, 100, _body(100, 1025)),
            'no_receivers')
        self.assertEqual(
            relay.offer_record(GROUP, A, 100, _body(100, 1025)),
            'accepted')
        # Destinations freeze at acceptance: leaving the group still leaves
        # the outstanding delivery in place until acknowledged or cancelled.
        relay.replace_group(GROUP, {})
        self.assertEqual(
            relay.offer_record(GROUP, A, 101, _body(101, 1025)),
            'no_receivers')
        relay.cancel_record(100)


class RecordReceiverTests(unittest.TestCase):
    def _frame(self, rid, index, total, chunk):
        import struct
        return struct.pack('!4sQBB', b'MCR1', rid, index, total) + chunk

    def test_out_of_order_duplicate_and_legacy_datagrams(self):
        receiver = RecordReceiver(('127.0.0.1', 1))
        chunks = [bytes((i,)) * 1024 for i in range(3)]
        chunks[-1] = chunks[-1][:1023]
        receiver.feed(b'plain legacy payload')
        receiver.feed(self._frame(5, 2, 3, chunks[2]))
        receiver.feed(self._frame(5, 0, 3, chunks[0]))
        self.assertIsNone(receiver.take(5))
        receiver.feed(self._frame(5, 0, 3, chunks[0]))  # duplicate
        receiver.feed(self._frame(5, 1, 3, chunks[1]))
        body = b''.join(chunks)
        self.assertEqual(receiver.take(5), body)
        self.assertIsNone(receiver.take(5))
        self.assertEqual(receiver.feedback(5), ())
        self.assertIsNone(receiver.feedback(6))

    def test_new_record_replaces_buffered_one(self):
        receiver = RecordReceiver(('127.0.0.1', 1))
        receiver.feed(self._frame(1, 0, 2, b'a' * 1024))
        receiver.feed(self._frame(2, 0, 2, b'b' * 1024))
        receiver.feed(self._frame(2, 1, 2, b'c' * 500))
        self.assertEqual(receiver.take(2), b'b' * 1024 + b'c' * 500)
        self.assertIsNone(receiver.take(1))

    def test_feedback_lists_missing_indexes(self):
        receiver = RecordReceiver(('127.0.0.1', 1))
        receiver.feed(self._frame(3, 1, 3, b'x' * 1024))
        self.assertEqual(receiver.feedback(3), (0, 2))


if __name__ == '__main__':
    unittest.main()
