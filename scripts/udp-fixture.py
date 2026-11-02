"""Disposable loopback UDP browser-verification fixture; never used by the product."""
import argparse
import socket

parser = argparse.ArgumentParser()
parser.add_argument("--client", help="approved loopback relay endpoint")
parser.add_argument("--expect-stopped", action="store_true")
args = parser.parse_args()
if args.client:
    host, port = args.client.rsplit(":", 1)
    if host != "127.0.0.1" or not 1024 <= int(port) <= 65535:
        raise SystemExit("Loopback high ports only")
    clients = [socket.socket(socket.AF_INET, socket.SOCK_DGRAM) for _ in range(2)]
    try:
        for index, client in enumerate(clients):
            client.settimeout(0.3 if args.expect_stopped else 1)
            client.connect((host, int(port)))
            packet = ("client-%d" % index).encode()
            client.send(packet)
            try:
                response = client.recv(8193)
            except (socket.timeout, ConnectionRefusedError):
                if args.expect_stopped:
                    print("stopped: no response for client", index)
                    continue
                raise
            if args.expect_stopped or response != b"echo:" + packet:
                raise SystemExit("Unexpected UDP response: %r" % response)
            print("actual UDP:", client.getsockname(), response.decode())
    finally:
        for client in clients:
            client.close()
else:
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.bind(("127.0.0.1", 0))
    print("UDP fixture: %s:%d" % server.getsockname(), flush=True)
    try:
        while True:
            packet, peer = server.recvfrom(8193)
            if len(packet) <= 8192:
                print("upstream received:", peer, repr(packet), flush=True)
                server.sendto(b"echo:" + packet, peer)
    except KeyboardInterrupt:
        pass
    finally:
        server.close()
