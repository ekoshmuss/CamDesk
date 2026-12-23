"""Имитатор камеры для проверки поиска в настоящей сети: camera_sim.py IP."""
import re
import socket
import sys
import threading

IP = sys.argv[1]
GROUP = "239.255.255.250"
REPLY = """<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"
 xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery" xmlns:dn="http://www.onvif.org/ver10/network/wsdl">
<s:Header><a:RelatesTo>{ref}</a:RelatesTo></s:Header><s:Body><d:ProbeMatches><d:ProbeMatch>
<d:Types>dn:NetworkVideoTransmitter</d:Types>
<d:Scopes>onvif://www.onvif.org/name/UNV onvif://www.onvif.org/hardware/IPC322</d:Scopes>
<d:XAddrs>http://{ip}/onvif/device_service</d:XAddrs>
</d:ProbeMatch></d:ProbeMatches></s:Body></s:Envelope>"""
SADP = b"""<?xml version="1.0" encoding="UTF-8"?><ProbeMatch><Types>inquiry</Types>
<DeviceDescription>DS-2CD2032-I</DeviceDescription><HttpPort>80</HttpPort><MAC>44-19-b6-01-02-03</MAC>
<IPv4Address>10.88.1.64</IPv4Address><Activated>true</Activated></ProbeMatch>"""


def member(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("", port))
    s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, socket.inet_aton(GROUP) + socket.inet_aton(IP))
    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 0)
    return s


def sadp():
    s = member(37020)
    while True:
        data, _ = s.recvfrom(65535)
        if b"<Probe>" in data:
            s.sendto(SADP, (GROUP, 37020))


def onvif():
    s = member(3702)
    while True:
        data, peer = s.recvfrom(65535)
        ref = re.search(rb"MessageID>([^<]*)", data)[1].decode()
        try:
            s.sendto(REPLY.format(ref=ref, ip=IP).encode(), peer)
        except OSError:  # чужая подсеть, маршрута нет: так ведёт себя и камера
            pass


threading.Thread(target=sadp, daemon=True).start()
print("камера", IP, flush=True)
onvif()
