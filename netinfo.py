"""Network helpers: pick default interface + detect local subnet."""
import os
import socket
import struct
import subprocess


def get_iface_and_subnet():
    """Return (interface, subnet_cidr) for the LAN route, e.g. ('wlan0','192.168.1.0/24')."""
    iface = mask = None
    try:
        with open("/proc/net/route") as f:
            default_if = None
            for line in f.readlines()[1:]:
                cols = line.strip().split()
                if len(cols) < 8:
                    continue
                dest_hex, mask_hex, if_name = cols[1], cols[7], cols[0]
                if dest_hex == "00000000":
                    default_if = if_name
                elif if_name not in ("lo",) and mask_hex != "00000000" and if_name not in ("docker0", "virbr0"):
                    if iface is None:
                        iface, mask = if_name, mask_hex
            if iface is None and default_if:
                iface, mask = default_if, "00FFFFFF"
    except Exception:
        pass

    if iface:
        ip = _iface_ip_proc(iface)
        if ip:
            dotted_mask = ".".join(str(b) for b in struct.pack("<I", int(mask, 16)))
            return iface, f"{_network(ip, dotted_mask)}/{_mask_to_cidr(dotted_mask)}"
        return iface, None

    # fallback: scapy routes (tuple length varies across versions)
    try:
        from scapy.all import conf
        conf.route.resync()
        for entry in conf.route.routes:
            if isinstance(entry, str):
                continue
            net, netmask, gw, if_face, addr = entry[:5]
            if netmask and str(netmask) not in ("0.0.0.0", "0L", "0"):
                cidr = sum(bin(int(x)).count("1") for x in str(netmask).split("."))
                return if_face, f"{_network(addr, str(netmask))}/{cidr}"
    except Exception:
        pass
    return None, None




def _iface_ip_proc(iface):
    out = subprocess.run(["ip", "-4", "-o", "addr", "show", "dev", iface],
                         capture_output=True, text=True).stdout
    for part in out.split():
        if "/" in part and part[0].isdigit():
            return part.split("/")[0]
    return None


def _mask_to_cidr(mask):
    return sum(bin(int(x)).count("1") for x in mask.split("."))


def _network(ip, mask):
    import itertools
    ip_i = struct.unpack("!I", socket.inet_aton(ip))[0]
    m_i = struct.unpack("!I", socket.inet_aton(mask))[0]
    net_i = ip_i & m_i
    return socket.inet_ntoa(struct.pack("!I", net_i))


def get_iface_mac(iface):
    """Return the hardware MAC address of an interface, or None."""
    if not iface:
        return None
    try:
        with open(f"/sys/class/net/{iface}/address") as f:
            mac = f.read().strip().lower()
        if mac and mac != "00:00:00:00:00:00":
            return mac
    except Exception:
        pass
    try:
        out = subprocess.run(["ip", "-o", "link", "show", "dev", iface],
                             capture_output=True, text=True).stdout
        for part in out.split():
            if "link/ether" in part or (len(part.split(":")) == 6 and part[0].isdigit()):
                return part.lower()
    except Exception:
        pass
    return None


def get_gateway(iface=None):
    """Return the IPv4 default gateway for iface (or any default route)."""
    try:
        out = subprocess.run(["ip", "-4", "route", "show", "default"],
                             capture_output=True, text=True, timeout=3).stdout
        for line in out.splitlines():
            parts = line.split()
            if "via" in parts and "dev" in parts:
                dev = parts[parts.index("dev") + 1]
                gw = parts[parts.index("via") + 1]
                if not iface or dev == iface:
                    return gw
    except Exception:
        pass
    try:
        with open("/proc/net/route") as f:
            for line in f.readlines()[1:]:
                cols = line.strip().split()
                if len(cols) >= 3 and cols[1] == "00000000" and cols[0] != "lo":
                    if not iface or cols[0] == iface:
                        return socket.inet_ntoa(struct.pack("<L", int(cols[2], 16)))
    except Exception:
        pass
    return None


def get_iface_ips(iface):
    """Return all IPv4/IPv6 addresses configured on iface."""
    ips = set()
    if not iface:
        return ips
    try:
        out = subprocess.run(["ip", "-o", "addr", "show", "dev", iface],
                             capture_output=True, text=True, timeout=3).stdout
        for line in out.splitlines():
            parts = line.split()
            for key in ("inet", "inet6"):
                if key in parts:
                    idx = parts.index(key)
                    if idx + 1 < len(parts):
                        ips.add(parts[idx + 1].split("/")[0].lower())
    except Exception:
        pass
    return ips


def get_gateway_mac(iface, gateway_ip):
    """Resolve the gateway MAC from the neighbour table, probing ARP if needed."""
    if not gateway_ip:
        return None
    try:
        out = subprocess.run(["ip", "neigh", "show", "dev", iface],
                             capture_output=True, text=True, timeout=3).stdout
        for line in out.splitlines():
            parts = line.split()
            if parts and parts[0] == gateway_ip and "lladdr" in parts:
                mac = parts[parts.index("lladdr") + 1].lower()
                if mac and mac != "00:00:00:00:00:00":
                    return mac
    except Exception:
        pass
    try:
        from scapy.all import ARP, Ether, srp1
        ans = srp1(Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=gateway_ip),
                   timeout=2, iface=iface, verbose=0)
        if ans is not None and getattr(ans, "hwsrc", None):
            return str(ans.hwsrc).lower()
    except Exception:
        pass
    return None


def root_check():
    return os.geteuid() == 0
