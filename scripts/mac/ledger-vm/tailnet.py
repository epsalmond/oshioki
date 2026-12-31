"""Give a throwaway Mac VM a Tailscale-like interface with one fake peer.

A connection from the VM to PEER leaves through the tunnel. This program swaps
its source and destination addresses and sends it back in, so the agent sees a
connection from PEER arrive on the Tailscale interface. Runs as root, creates a
file when the interface is up, and stops when that file is removed.
"""

import fcntl
from pathlib import Path
import select
import socket
import struct
import subprocess
import sys

MAC = ("100.64.0.9", "fd7a:115c:a1e0::9")
PEER = "100.64.0.10"
CTLIOCGINFO = 0xC0644E03
UTUN_OPT_IFNAME = 2


def swapped(packet):
    family, body = packet[:4], bytearray(packet[4:])
    start, size = (12, 4) if body[0] >> 4 == 4 else (8, 16)
    source, target = body[start:start + size], body[start + size:start + 2 * size]
    # Swapping two fields keeps every checksum over them valid.
    body[start:start + 2 * size] = target + source
    return family + bytes(body)


def main(ready):
    tunnel = socket.socket(socket.PF_SYSTEM, socket.SOCK_DGRAM, socket.SYSPROTO_CONTROL)
    info = bytearray(struct.pack("I96s", 0, b"com.apple.net.utun_control"))
    fcntl.ioctl(tunnel, CTLIOCGINFO, info)
    tunnel.connect((struct.unpack("I96s", info)[0], 0))
    name = tunnel.getsockopt(socket.SYSPROTO_CONTROL, UTUN_OPT_IFNAME, 32).rstrip(b"\0").decode()
    for command in (["ifconfig", name, "inet", MAC[0], PEER, "netmask", "255.255.255.255", "up"],
                    ["ifconfig", name, "inet6", MAC[1], "prefixlen", "48"]):
        subprocess.run(command, check=True)
    ready.write_text(name)
    while ready.exists():
        if select.select([tunnel], [], [], 0.2)[0]:
            packet = tunnel.recv(65536)
            if packet[4] >> 4 == 4:
                tunnel.send(swapped(packet))


if __name__ == "__main__":
    main(Path(sys.argv[1]))
