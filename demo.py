import socket

from multicast_relay import MulticastRelay


def main():
    with MulticastRelay() as relay, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as listener:
        listener.bind(('127.0.0.1', 0))
        listener.settimeout(1)
        group = '239.10.0.9'
        selected = '192.0.2.10'
        relay.subscribe(group, listener.getsockname(), 'include', [selected])
        sent = relay.forward(group, selected, b'mesh telemetry')
        print(f'forwarded={len(sent)} actual={listener.recv(128)!r}')
        sent = relay.forward(group, '192.0.2.11', b'filtered')
        print(f'filtered deliveries={len(sent)}')


if __name__ == '__main__':
    main()
