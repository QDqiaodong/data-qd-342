import socket
import unittest

from multicast_relay import MulticastRelay


class RelayTests(unittest.TestCase):
    def listener(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(sock.close)
        sock.bind(('127.0.0.1', 0))
        sock.settimeout(1)
        return sock

    def test_source_filters_change_independent_receivers(self):
        group = '239.4.2.1'
        selected, other = '192.0.2.10', '192.0.2.11'
        included, excluded = self.listener(), self.listener()
        with MulticastRelay() as relay:
            relay.subscribe(group, included.getsockname(), 'include', [selected])
            relay.subscribe(group, excluded.getsockname(), 'exclude', [selected])
            self.assertEqual(len(relay.forward(group, selected, b'only included')), 1)
            self.assertEqual(len(relay.forward(group, other, b'only excluded')), 1)
            self.assertEqual(included.recv(64), b'only included')
            self.assertEqual(excluded.recv(64), b'only excluded')
            self.assertEqual(relay.forward('239.4.2.2', selected, b'other group'), ())
            relay.leave(group, included.getsockname())
            self.assertEqual(relay.forward(group, selected, b'after leave'), ())
            for listener in (included, excluded):
                listener.setblocking(False)
                with self.assertRaises(BlockingIOError):
                    listener.recv(64)

    def test_invalid_replacement_keeps_live_membership(self):
        listener = self.listener()
        with MulticastRelay() as relay:
            destination = listener.getsockname()
            relay.subscribe('239.4.2.1', destination, 'exclude', [])
            with self.assertRaises(ValueError):
                relay.subscribe('239.4.2.1', destination, 'include', ['224.0.0.2'])
            sent, = relay.forward('239.4.2.1', '192.0.2.9', b'original rule')
            self.assertFalse(sent.error)
            self.assertEqual(listener.recv(64), b'original rule')
