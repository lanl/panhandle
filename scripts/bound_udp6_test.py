#!/usr/bin/env python3
"""Exercise blocking IPv6 UDP receives for panhandle's --bound monitor.

A server thread sends one datagram per delay interval to a client socket bound to
::1. The client blocks in recvfrom(), which enters the kernel's udpv6_recvmsg,
so each receive should register as one "Network Wait" event for this process.

Usage:
    python3 bound_udp6_test.py [delay_seconds] [iterations]

Exits nonzero if IPv6 UDP is unavailable; callers may skip the check instead.
"""
import socket
import sys
import threading
import time
import os

HOST = "::1"
DELAY = float(sys.argv[1]) if len(sys.argv) > 1 else 2.0
ITERATIONS = int(sys.argv[2]) if len(sys.argv) > 2 else 30


def server(sock, client_addr):
    for i in range(ITERATIONS):
        time.sleep(DELAY)  # force the client's recvfrom() to actually block
        sock.sendto(f"message {i}\n".encode(), client_addr)
    sock.close()


def client(sock):
    for _ in range(ITERATIONS):
        data, _ = sock.recvfrom(1024)  # <-- blocks in udpv6_recvmsg
        print(f"received: {data.decode().strip()}", flush=True)


if __name__ == "__main__":
    server_sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    server_sock.bind((HOST, 0))
    client_sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    client_sock.bind((HOST, 0))

    print(f"PID: {os.getpid()}", flush=True)
    print(
        f"Sending {ITERATIONS} datagrams, {DELAY}s apart, over [{HOST}]",
        flush=True,
    )
    t = threading.Thread(target=server, args=(server_sock, client_sock.getsockname()))
    t.start()
    client(client_sock)
    t.join()
    client_sock.close()