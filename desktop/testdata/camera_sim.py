"""Имитатор камеры для проверки поиска в настоящей сети: camera_sim.py IP."""
import re
import socket
import sys
import threading

IP = sys.argv[1]


def member(group, port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("", port))
    s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, socket.inet_aton(group) + socket.inet_aton(IP))
    return s


def onvif():
    s = member("239.255.255.250", 3702)
    while True:
        data, peer = s.recvfrom(65535)
        ref = re.search(rb"MessageID>([^<]*)", data)[1].decode()
        reply = (
            f"<E><Header><RelatesTo>{ref}</RelatesTo></Header><Body><ProbeMatches><ProbeMatch>"
            f"<Types>dn:NetworkVideoTransmitter</Types><Scopes>onvif://www.onvif.org/name/UNV onvif://www.onvif.org/hardware/IPC322</Scopes>"
            f"<XAddrs>http://{IP}/onvif/device_service</XAddrs></ProbeMatch></ProbeMatches></Body></E>"
        )
        try:
            s.sendto(reply.encode(), peer)
            print("onvif", peer, flush=True)
        except OSError as e:  # чужая подсеть, маршрута нет: так ведёт себя и камера
            print("onvif", peer, e, flush=True)


def igmp():
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IGMP)
    while True:
        data, peer = s.recvfrom(65535)
        print("igmp", peer[0], data[20:].hex(), flush=True)


threading.Thread(target=igmp, daemon=True).start()
print("камера", IP, flush=True)
onvif()
