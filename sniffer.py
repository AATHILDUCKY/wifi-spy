"""Background packet sniffer + device discovery.

Captures every packet visible on the interface (promiscuous mode):
  - ARP / IP / TCP / UDP / ICMP packet summaries and byte counters
  - DNS queries ("what they searched / looked up")
  - HTTP requests (pages, full URLs) and plaintext HTTP logins
  - TLS ClientHello SNI (HTTPS site names, without decrypting anything)
  - DHCP hostnames

Note: on a switched/WiFi network a normal client only receives its own
unicast traffic plus broadcast/multicast frames. HTTPS payloads are encrypted
and are never decrypted here. Use only on networks you own or are authorized
to monitor.
"""
import base64
import concurrent.futures
import ipaddress
import json
import os
import re
import socket
import subprocess
import threading
import time
import urllib.parse

from scapy.all import sniff, ARP, IP, IPv6, TCP, UDP, ICMP, DNS, DNSQR, Raw, Ether, srp
from scapy.layers.http import HTTPRequest, HTTP
from scapy.layers.dhcp import DHCP

import db
import netinfo
import secret_extract

LAST_ERROR = None
LOCAL_MAC = None
LOCAL_IPS = set()
HTTP_PORTS = (80, 81, 8000, 8080, 8081, 8888, 3128)
TLS_PORTS = (443, 8443, 9443, 4443)
USER_KEYS = re.compile(r"user(name)?|login|email|account|log-in|mail|id", re.I)
PASS_KEYS = re.compile(r"pass(word)?|passwd|pwd|pass|secret|token", re.I)
LOGIN_HINT = re.compile(r"login|log-in|signin|sign-in|auth|session|account|submit|password|passwd", re.I)
HTTP_METHODS = (b"GET ", b"POST", b"PUT ", b"HEAD", b"DELE", b"OPTI", b"PATC")

# Small built-in OUI (MAC prefix) -> vendor map for common devices.
OUI = {
    "00:50:56": "VMware", "00:0c:29": "VMware", "00:05:69": "VMware",
    "00:1a:11": "Google", "3c:5a:b4": "Google", "f4:f5:d8": "Google",
    "f4:f5:e8": "Google", "54:60:09": "Google", "da:a1:19": "Google",
    "00:1b:63": "Apple", "00:1e:c2": "Apple", "00:25:00": "Apple",
    "3c:07:54": "Apple", "40:6c:8f": "Apple", "48:60:bc": "Apple",
    "5c:95:ae": "Apple", "60:33:4b": "Apple", "7c:d1:c3": "Apple",
    "8c:85:90": "Apple", "a4:5e:60": "Apple", "ac:bc:32": "Apple",
    "b8:27:eb": "Raspberry Pi", "dc:a6:32": "Raspberry Pi", "e4:5f:01": "Raspberry Pi",
    "24:0a:c4": "Espressif", "30:ae:a4": "Espressif", "3c:71:bf": "Espressif",
    "84:cc:a8": "Espressif", "a4:cf:12": "Espressif", "ec:fa:bc": "Espressif",
    "00:1a:2b": "Samsung", "00:21:19": "Samsung", "2c:ae:2b": "Samsung",
    "34:23:ba": "Samsung", "38:aa:3c": "Samsung", "5c:0a:5b": "Samsung",
    "78:1f:db": "Samsung", "8c:77:12": "Samsung", "b4:79:a7": "Samsung",
    "c8:19:f7": "Samsung", "d0:22:be": "Samsung", "e8:50:8b": "Samsung",
    "00:9e:c8": "Xiaomi", "28:6c:07": "Xiaomi", "34:ce:00": "Xiaomi",
    "50:64:2b": "Xiaomi", "64:09:80": "Xiaomi", "78:11:dc": "Xiaomi",
    "8c:be:be": "Xiaomi", "a0:86:c6": "Xiaomi", "f0:b4:29": "Xiaomi",
    "00:e0:fc": "Huawei", "04:bd:70": "Huawei", "18:c5:8a": "Huawei",
    "28:6e:d4": "Huawei", "48:46:fb": "Huawei", "70:72:3c": "Huawei",
    "80:fb:06": "Huawei", "9c:28:ef": "Huawei", "d0:7a:b5": "Huawei",
    "00:1b:21": "Intel", "00:1e:64": "Intel", "00:21:6a": "Intel",
    "3c:a9:f4": "Intel", "44:38:39": "Intel", "58:91:cf": "Intel",
    "7c:7a:91": "Intel", "94:65:9c": "Intel", "a0:a8:cd": "Intel",
    "00:e0:4c": "Realtek", "00:1c:f0": "D-Link", "00:26:5a": "D-Link",
    "1c:7e:e5": "D-Link", "28:10:7b": "D-Link", "c8:d3:a3": "D-Link",
    "00:1d:7e": "Cisco", "00:24:97": "Cisco", "00:26:0b": "Cisco",
    "2c:3f:38": "Cisco", "50:67:ae": "Cisco", "70:6b:b9": "Cisco",
    "00:14:22": "Dell", "00:21:70": "Dell", "18:03:73": "Dell",
    "b0:83:fe": "Dell", "f8:bc:12": "Dell", "f8:b1:56": "Dell",
    "00:1e:0b": "HP", "00:23:7d": "HP", "3c:d9:2b": "HP",
    "94:57:a5": "HP", "a0:48:1c": "HP", "a0:b3:cc": "HP",
    "00:1f:3a": "Asus", "04:d4:c4": "Asus", "2c:56:dc": "Asus",
    "50:46:5d": "Asus", "ac:22:0b": "Asus", "d8:50:e6": "Asus",
    "00:14:6c": "Netgear", "00:1f:33": "Netgear", "20:e5:2a": "Netgear",
    "28:c6:8e": "Netgear", "a0:40:a0": "Netgear", "c0:3f:0e": "Netgear",
    "00:27:19": "TP-Link", "14:cc:20": "TP-Link", "50:c7:bf": "TP-Link",
    "60:e3:27": "TP-Link", "a4:2b:b0": "TP-Link", "b0:4e:26": "TP-Link",
    "00:1a:8c": "OnePlus", "64:a2:f9": "OnePlus", "94:65:2d": "OnePlus",
    "00:1f:3c": "Motorola", "40:78:6a": "Motorola", "c0:ee:fb": "Motorola",
    "00:24:54": "LG", "10:68:3f": "LG", "2c:54:cf": "LG", "a8:16:b2": "LG",
    "00:13:a9": "Sony", "30:f9:ed": "Sony", "54:42:49": "Sony", "fc:0f:e6": "Sony",
    "00:1e:75": "Microsoft", "28:18:78": "Microsoft", "60:45:bd": "Microsoft",
    "7c:1e:52": "Microsoft", "98:5f:d3": "Microsoft",
    "00:16:3e": "Xen", "08:00:27": "VirtualBox", "52:54:00": "QEMU/KVM",
    "00:1c:42": "Parallels", "f0:18:98": "Nintendo", "98:b6:e9": "Nintendo",
    "00:26:bb": "Apple", "38:f9:d3": "Apple", "88:66:5a": "Apple",
}


def vendor_for(mac):
    if not mac:
        return None
    return OUI.get(mac.lower()[:8])


def set_local(iface):
    """Remember this host's MAC/IPs so forwarded copies can be skipped."""
    global LOCAL_MAC, LOCAL_IPS
    mac = netinfo.get_iface_mac(iface)
    LOCAL_MAC = mac.lower() if mac else None
    LOCAL_IPS = {ip.lower() for ip in netinfo.get_iface_ips(iface)}
    return LOCAL_MAC, LOCAL_IPS


def is_forwarded_copy(src_mac, src_ip):
    """True for the kernel-forwarded duplicate of traffic routed through us.

    With ARP redirection enabled, this host sees the original frame from the
    LAN device (eth.src = device MAC) and then the kernel-forwarded copy
    (eth.src = our MAC, IP src = device IP). The forwarded copy must be
    ignored to avoid double counting and mis-attribution.
    """
    if not LOCAL_MAC or not src_mac or not src_ip:
        return False
    if str(src_mac).lower() != LOCAL_MAC:
        return False
    return str(src_ip).lower() not in LOCAL_IPS


def is_spoofed_arp(mac, ip):
    """True for ARP frames this host sends on behalf of another IP (ARP redirect)."""
    if not LOCAL_MAC or not mac or not ip:
        return False
    if str(mac).lower() != LOCAL_MAC:
        return False
    return str(ip).lower() not in LOCAL_IPS


# --------------------------------------------------------------------------- #
# packet parsing helpers
# --------------------------------------------------------------------------- #
def _form_fields(body: str, content_type: str = ""):
    """Extract every field + username/password guesses from a request body.

    Handles urlencoded forms, JSON bodies and simple multipart/form-data.
    """
    ct = (content_type or "").lower()
    pairs = []
    if "application/json" in ct or body.lstrip().startswith("{"):
        try:
            obj = json.loads(body)

            def walk(o, prefix=""):
                if isinstance(o, dict):
                    for k, v in o.items():
                        key = f"{prefix}{k}"
                        if isinstance(v, (dict, list)):
                            walk(v, key + ".")
                        else:
                            pairs.append((key, str(v)))
                elif isinstance(o, list):
                    for i, v in enumerate(o):
                        walk(v, f"{prefix}{i}.")

            walk(obj)
        except Exception:
            pairs = []
    elif "multipart/form-data" in ct:
        try:
            for m in re.finditer(r'name="([^"]+)"[^\r\n]*\r\n\r\n(.*?)\r\n', body, re.S):
                pairs.append((m.group(1), m.group(2)))
        except Exception:
            pairs = []
    if not pairs:
        try:
            pairs = urllib.parse.parse_qsl(body, keep_blank_values=True)
        except Exception:
            pairs = []
    user = pwd = None
    fields = []
    for k, v in pairs:
        fields.append(f"{k}={v}")
        if user is None and USER_KEYS.search(k):
            user = v
        elif pwd is None and PASS_KEYS.search(k):
            pwd = v
    return user, pwd, "&".join(fields[:60])


def _basic_auth(header_value: str):
    try:
        decoded = base64.b64decode(header_value).decode("utf-8", "replace")
        if ":" in decoded:
            u, p = decoded.split(":", 1)
            return u, p
    except Exception:
        pass
    return None, None


def _parse_sni(data: bytes):
    """Return the SNI hostname from a TLS ClientHello, or None."""
    try:
        if len(data) < 5 or data[0] != 0x16:
            return None
        rec_len = int.from_bytes(data[3:5], "big")
        hs = data[5:5 + rec_len]
        if len(hs) < 4 or hs[0] != 0x01:
            return None
        p = 4 + 2 + 32  # handshake header + client version + random
        if p >= len(hs):
            return None
        sid_len = hs[p]
        p += 1 + sid_len
        if p + 2 > len(hs):
            return None
        cs_len = int.from_bytes(hs[p:p + 2], "big")
        p += 2 + cs_len
        if p >= len(hs):
            return None
        comp_len = hs[p]
        p += 1 + comp_len
        if p + 2 > len(hs):
            return None
        ext_len = int.from_bytes(hs[p:p + 2], "big")
        p += 2
        end = min(len(hs), p + ext_len)
        while p + 4 <= end:
            etype = int.from_bytes(hs[p:p + 2], "big")
            elen = int.from_bytes(hs[p + 2:p + 4], "big")
            p += 4
            if etype == 0x0000:  # server_name extension
                edata = hs[p:p + elen]
                if len(edata) >= 5:
                    nlen = int.from_bytes(edata[3:5], "big")
                    name = edata[5:5 + nlen]
                    return name.decode("ascii", "replace") or None
            p += elen
    except Exception:
        return None
    return None


def _handle_http_raw(raw, src_mac, src_ip, dst_ip):
    """Parse an HTTP request, store it and any plaintext credentials."""
    try:
        req = HTTP(raw)
        if HTTPRequest not in req:
            return None
        r = req[HTTPRequest]
        method = r.Method.decode(errors="replace")
        path = r.Path.decode(errors="replace")
        host = (r.Host.decode(errors="replace") if r.Host else dst_ip)
        ua = (r.User_Agent.decode(errors="replace") if r.User_Agent else "")
        url = f"http://{host}{path}"

        db.add_http(src_mac, src_ip, dst_ip, host, method, url, ua, "")

        ctype = ""
        try:
            if getattr(r, "Content_Type", None):
                ctype = r.Content_Type.decode(errors="replace")
        except Exception:
            pass
        parts = raw.split(b"\r\n\r\n", 1)
        headers_txt = parts[0].decode("utf-8", "replace")
        body_txt = parts[1].decode("utf-8", "replace") if len(parts) == 2 else ""
        findings = secret_extract.extract_request(method, host, url, headers_txt,
                                                  body_txt, ctype)
        secret_extract.save_findings(findings, src_mac, src_ip, host, url)
        return f"{method} {host}{path}"
    except Exception:
        return None


# --------------------------------------------------------------------------- #
# buffered packet/device writes (flush thread)
# --------------------------------------------------------------------------- #
_buf_lock = threading.Lock()
_pkt_buf = []
_dev_buf = {}  # mac -> [ip, packets, bytes]


def _record_device(mac, ip, packets=0, bytes_=0):
    if not mac:
        return
    with _buf_lock:
        e = _dev_buf.get(mac)
        if e is None:
            _dev_buf[mac] = [ip, packets, bytes_]
        else:
            if ip:
                e[0] = ip
            e[1] += packets
            e[2] += bytes_


def _record_packet(ts, src_mac, dst_mac, src_ip, dst_ip, proto, sport, dport, length, info):
    with _buf_lock:
        _pkt_buf.append((ts, src_mac, dst_mac, src_ip, dst_ip, proto, sport, dport, length, info))
    _record_device(src_mac, src_ip, 1, length)


def clear_buffers():
    """Drop pending buffered packets/device counters (used by Clear All Data)."""
    with _buf_lock:
        _pkt_buf.clear()
        _dev_buf.clear()


_flusher_lock = threading.Lock()
_flusher_started = False


def _flush_loop():
    while True:
        time.sleep(0.5)
        try:
            with _buf_lock:
                pkts = _pkt_buf[:]
                _pkt_buf.clear()
                devs = dict(_dev_buf)
                _dev_buf.clear()
            if pkts:
                db.add_packets(pkts)
            for mac, (ip, p, b) in devs.items():
                db.upsert_device(mac, ip, vendor=vendor_for(mac), packets=p, bytes_=b)
        except Exception as e:
            print("[flush]", e)


def start_flusher():
    """Start the shared buffer-flush thread once (used by both engines)."""
    global _flusher_started
    with _flusher_lock:
        if not _flusher_started:
            _flusher_started = True
            threading.Thread(target=_flush_loop, daemon=True).start()


def handle_packet(pkt):
    try:
        now = time.time()
        src_mac = getattr(pkt, "src", "") or ""
        dst_mac = getattr(pkt, "dst", "") or ""

        if ARP in pkt:
            a = pkt[ARP]
            if is_spoofed_arp(a.hwsrc, a.psrc):
                return
            if a.op in (1, 2) and a.hwsrc and a.psrc:
                db.upsert_device(a.hwsrc, a.psrc, vendor=vendor_for(a.hwsrc))
            if a.op == 1:
                info = f"who-has {a.pdst}? tell {a.psrc}"
            else:
                info = f"{a.psrc} is-at {a.hwsrc}"
            _record_packet(now, a.hwsrc, dst_mac, a.psrc, a.pdst, "ARP", None, None, len(pkt), info)
            return

        if IP in pkt:
            ip = pkt[IP]
        elif IPv6 in pkt:
            ip = pkt[IPv6]
        else:
            return
        src_ip, dst_ip = ip.src, ip.dst
        if is_forwarded_copy(src_mac, src_ip):
            return
        sport = dport = None
        proto = "IP"
        info = ""

        if TCP in pkt:
            t = pkt[TCP]
            sport, dport = t.sport, t.dport
            payload = bytes(t.payload) if Raw in pkt else b""
            if payload[:4] in HTTP_METHODS or (dport in HTTP_PORTS and payload):
                if payload[:4] in HTTP_METHODS:
                    hinfo = _handle_http_raw(payload, src_mac, src_ip, dst_ip)
                    if hinfo:
                        proto, info = "HTTP", hinfo
                    else:
                        proto, info = "TCP", f"{sport} -> {dport}"
                else:
                    proto, info = "TCP", f"{sport} -> {dport}"
            elif payload[:1] == b"\x16" and (dport in TLS_PORTS or sport in TLS_PORTS or len(payload) > 5):
                sni = _parse_sni(payload)
                if sni:
                    db.add_tls(src_mac, src_ip, dst_ip, sni, dport)
                    proto, info = "TLS", f"ClientHello SNI: {sni}"
                else:
                    proto, info = "TLS", f"{sport} -> {dport} (encrypted)"
            else:
                flags = t.sprintf("%flags%")
                proto, info = "TCP", f"{sport} -> {dport} [{flags}]"
        elif UDP in pkt:
            u = pkt[UDP]
            sport, dport = u.sport, u.dport
            if DNS in pkt:
                d = pkt[DNS]
                qname = ""
                qtype = ""
                if DNSQR in pkt:
                    try:
                        qname = pkt[DNSQR].qname.decode("utf-8", "replace").rstrip(".")
                        qtype = str(pkt[DNSQR].qtype)
                    except Exception:
                        pass
                if d.qr == 0:
                    if qname:
                        db.add_dns(src_mac, src_ip, qname, server=dst_ip, qtype=qtype)
                        proto, info = "DNS", f"query {qname}"
                    else:
                        proto, info = "UDP", f"{sport} -> {dport}"
                else:
                    answers = []
                    try:
                        rr = d.an
                        while rr is not None and rr.__class__.__name__ != "NoPayload":
                            if getattr(rr, "type", None) in (1, 28) and hasattr(rr, "rdata"):
                                answers.append(str(rr.rdata))
                            rr = getattr(rr, "payload", None)
                    except Exception:
                        pass
                    if qname and answers:
                        client_mac = db.mac_for_ip(dst_ip) or ""
                        db.attach_dns_answers(qname, ",".join(answers), src_mac=client_mac)
                        proto, info = "DNS", f"response {qname} -> {', '.join(answers)}"
                    else:
                        proto, info = "DNS", f"response {qname}" if qname else f"UDP {sport} -> {dport}"
            elif DHCP in pkt:
                hostname = None
                try:
                    for opt in pkt[DHCP].options:
                        if isinstance(opt, tuple) and opt[0] == "hostname":
                            hostname = opt[1].decode("utf-8", "replace") if isinstance(opt[1], bytes) else str(opt[1])
                except Exception:
                    pass
                if hostname and src_mac:
                    db.upsert_device(src_mac, src_ip, hostname=hostname, vendor=vendor_for(src_mac))
                proto, info = "DHCP", f"hostname={hostname}" if hostname else f"{sport} -> {dport}"
            else:
                proto, info = "UDP", f"{sport} -> {dport}"
        elif ICMP in pkt:
            proto, info = "ICMP", f"type={pkt[ICMP].type} code={pkt[ICMP].code}"

        _record_packet(now, src_mac, dst_mac, src_ip, dst_ip, proto, sport, dport, len(pkt), info)
    except Exception:
        pass


class Sniffer(threading.Thread):
    def __init__(self, iface):
        super().__init__(daemon=True)
        self.iface = iface
        self.stop_flag = threading.Event()

    def run(self):
        global LAST_ERROR
        LAST_ERROR = None
        start_flusher()

        def stopped(_):
            return self.stop_flag.is_set()

        try:
            sniff(iface=self.iface, prn=handle_packet, store=False,
                  promisc=True, filter="arp or ip or ip6", stop_filter=stopped)
        except Exception as e:
            LAST_ERROR = str(e)
            print(f"[sniffer] stopped: {e}")

    def stop(self):
        self.stop_flag.set()


# --------------------------------------------------------------------------- #
# device discovery (works with or without root)
# --------------------------------------------------------------------------- #
def arp_scan(iface, subnet):
    """Active ARP scan (needs root)."""
    if not subnet:
        return 0
    try:
        answered, _ = srp(Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=subnet),
                          timeout=3, iface=iface, verbose=0)
    except Exception as e:
        print(f"[arp] skipped: {e}")
        return 0
    found = 0
    for _, rcv in answered:
        db.upsert_device(rcv.src, rcv.psrc, vendor=vendor_for(rcv.src))
        found += 1
    return found


def _ping(ip):
    try:
        subprocess.run(["ping", "-c", "1", "-W", "1", ip],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=2)
    except Exception:
        pass


def ping_sweep(subnet):
    """ICMP sweep; populates the ARP/neighbour table even without root."""
    if not subnet:
        return
    try:
        net = ipaddress.ip_network(subnet, strict=False)
    except Exception:
        return
    hosts = [str(h) for h in net.hosts()]
    if len(hosts) > 1024:
        hosts = hosts[:1024]
    with concurrent.futures.ThreadPoolExecutor(max_workers=128) as ex:
        list(ex.map(_ping, hosts))


def discover_from_neigh(iface):
    """Read the kernel neighbour table and record every resolved device."""
    try:
        out = subprocess.run(["ip", "neigh", "show", "dev", iface],
                             capture_output=True, text=True, timeout=5).stdout
    except Exception:
        return
    for line in out.splitlines():
        parts = line.split()
        if "lladdr" not in parts:
            continue
        try:
            ip = parts[0]
            mac = parts[parts.index("lladdr") + 1]
        except Exception:
            continue
        if not mac or mac == "00:00:00:00:00:00":
            continue
        db.upsert_device(mac, ip, vendor=vendor_for(mac))


def resolve_hostnames():
    """Best-effort reverse DNS for devices that have no hostname yet."""
    try:
        rows = db.query("SELECT mac, ip FROM devices WHERE hostname IS NULL AND ip IS NOT NULL")
    except Exception:
        return
    for r in rows:
        try:
            name = socket.gethostbyaddr(r["ip"])[0]
            if name and name != r["ip"]:
                db.upsert_device(r["mac"], r["ip"], hostname=name)
        except Exception:
            pass


class Discovery(threading.Thread):
    """Periodically discover devices so the device list is always populated."""

    def __init__(self, iface, subnet):
        super().__init__(daemon=True)
        self.iface = iface
        self.subnet = subnet

    def run(self):
        while True:
            try:
                if os.geteuid() == 0 and self.subnet:
                    arp_scan(self.iface, self.subnet)
                if self.subnet:
                    ping_sweep(self.subnet)
                discover_from_neigh(self.iface)
                resolve_hostnames()
            except Exception as e:
                print("[discovery]", e)
            time.sleep(30)
