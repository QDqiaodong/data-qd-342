import socket
import unittest

from multicast_relay import MulticastRelay
import ipaddress

GROUP = '239.4.2.1'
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


if __name__ == '__main__':
    unittest.main()
