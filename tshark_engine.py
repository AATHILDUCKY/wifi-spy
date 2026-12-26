"""Wireshark/tshark capture engine.

Runs `tshark` (the Wireshark CLI dissector) in streaming field mode and feeds
the same SQLite database as the scapy engine: devices, packets, full HTTP
requests + responses (headers and bodies, TCP-reassembled, IPv4 + IPv6),
TLS SNI, DNS queries and plaintext HTTP credentials / form inputs.

tshark needs capture permission (root, or the user in the `wireshark` group).
Falls back to the scapy engine in app.py if tshark is not installed or
CAPTURE_ENGINE=scapy is set.
"""
import re
import shutil
import subprocess
import threading
import time

import db
import secret_extract
import sniffer

US = "\x1f"  # aggregator for multi-value fields
LOGIN_HINT = re.compile(r"login|log-in|signin|sign-in|auth|session|account|submit|password|passwd", re.I)

FIELDS = [
    "frame.time_epoch", "frame.len", "frame.number", "eth.src", "eth.dst",
    "ip.src", "ip.dst", "ipv6.src", "ipv6.dst",
    "_ws.col.Protocol", "tcp.srcport", "tcp.dstport", "udp.srcport", "udp.dstport",
    "http.request.method", "http.host", "http.request.uri", "http.user_agent",
    "http.authorization", "http.content_type", "http.file_data", "http.response.code",
    "http.request_in", "http.request.line", "http.response.line",
    "tls.handshake.extensions_server_name", "dns.qry.name", "dns.flags.response",
    "arp.src.hw_mac", "arp.dst.hw_mac", "arp.src.proto_ipv4", "arp.dst.proto_ipv4",
    "_ws.col.Info", "dns.a", "dns.aaaa", "dns.qry.type",
]
NF = len(FIELDS)
BODY_LIMIT = 100000


def _one(v):
    return v.split(US)[0] if v else v


def _join_lines(agg):
    if not agg:
        return ""
    parts = []
    for p in agg.split(US):
        p = p.replace("\\r\\n", "").replace("\\n", "").strip()
        if p:
            parts.append(p)
    return "\n".join(parts)


def _decode_body(hexstr, limit=BODY_LIMIT):
    if not hexstr:
        return ""
    hexstr = _one(hexstr).replace(":", "")
    try:
        raw = bytes.fromhex(hexstr)
    except Exception:
        return ""
    truncated = len(raw) > limit
    raw = raw[:limit]
    if not raw:
        return ""
    sample = raw[:512]
    printable = sum(1 for b in sample if 32 <= b < 127 or b in (9, 10, 13)) / len(sample)
    if printable >= 0.85:
        text = raw.decode("utf-8", "replace")
    else:
        text = (f"[binary payload — {len(raw)} bytes shown, hex preview]\n"
                + raw[:256].hex(" "))
    if truncated:
        text += "\n… (truncated)"
    return text


class TsharkSniffer(threading.Thread):
    def __init__(self, iface):
        super().__init__(daemon=True)
        self.iface = iface
        self.stop_flag = threading.Event()
        self.proc = None

    def run(self):
        sniffer.LAST_ERROR = None
        sniffer.start_flusher()
        tshark = shutil.which("tshark")
        if not tshark:
            sniffer.LAST_ERROR = "tshark is not installed"
            return
        attempts = 0
        while not self.stop_flag.is_set():
            self._run_once(tshark)
            if self.stop_flag.is_set():
                break
            attempts += 1
            err = (sniffer.LAST_ERROR or "").lower()
            if any(w in err for w in ("permission", "not permitted", "no such device",
                                      "doesn't exist", "not found")):
                break
            if attempts >= 10:
                break
            print(f"[tshark] restarting capture in 2s (attempt {attempts})")
            time.sleep(2)

    def _run_once(self, tshark):
        sniffer.LAST_ERROR = None
        cmd = [tshark, "-i", self.iface, "-l", "-n", "-T", "fields",
               "-E", "separator=\t", "-E", "occurrence=a", "-E", "aggregator=" + US,
               "-f", "arp or ip or ip6"]
        for f in FIELDS:
            cmd += ["-e", f]
        err_lines = []
        try:
            self.proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                         text=True, bufsize=1)
        except Exception as e:
            sniffer.LAST_ERROR = str(e)
            print(f"[tshark] failed to start: {e}")
            return

        def read_err():
            try:
                for line in self.proc.stderr:
                    line = line.strip()
                    if line:
                        err_lines.append(line)
                        if len(err_lines) > 30:
                            err_lines.pop(0)
            except Exception:
                pass

        reader = threading.Thread(target=read_err, daemon=True)
        reader.start()
        try:
            for line in self.proc.stdout:
                if self.stop_flag.is_set():
                    break
                self._handle_line(line.rstrip("\n"))
        except Exception as e:
            sniffer.LAST_ERROR = str(e)
        finally:
            try:
                if self.proc and self.proc.poll() is None:
                    self.proc.terminate()
            except Exception:
                pass
            reader.join(timeout=0.5)
            if not self.stop_flag.is_set() and sniffer.LAST_ERROR is None:
                msg = err_lines[-1] if err_lines else (
                    f"tshark exited (code {self.proc.returncode if self.proc else '?'})")
                sniffer.LAST_ERROR = msg
                print(f"[tshark] {msg}")

    def _creds(self, src_mac, src_ip, host, url, method, headers_text, body_text,
               content_type):
        findings = secret_extract.extract_request(
            method, host, url, headers_text, body_text, content_type)
        secret_extract.save_findings(findings, src_mac, src_ip, host, url)

    def _handle_line(self, line):
        try:
            p = line.split("\t")
            if len(p) < NF:
                p += [""] * (NF - len(p))
            (ts_s, length_s, frame_s, src_mac, dst_mac, ip_src, ip_dst, ipv6_src, ipv6_dst,
             proto_col, tsport, tdport, usport, udport, method, host, uri, ua, auth,
             ctype, file_data_hex, resp_code, request_in_s, req_lines, resp_lines,
             sni, dns_q, dns_resp, arp_smac, arp_dmac, arp_sip, arp_dip, info,
             dns_a, dns_aaaa, dns_qtype) = p[:NF]

            try:
                now = float(_one(ts_s)) if ts_s else time.time()
            except Exception:
                now = time.time()
            try:
                length = int(_one(length_s)) if length_s else 0
            except Exception:
                length = 0
            try:
                frame_no = int(_one(frame_s)) if frame_s else 0
            except Exception:
                frame_no = 0
            try:
                request_in = int(_one(request_in_s)) if request_in_s else 0
            except Exception:
                request_in = 0

            method = _one(method)
            host = _one(host)
            uri = _one(uri)
            ua = _one(ua)
            ctype = _one(ctype)
            resp_code = _one(resp_code)
            sni = _one(sni)
            dns_q = _one(dns_q)
            dns_resp = _one(dns_resp)
            info = _one(info)

            if proto_col.upper() == "ARP" or arp_sip or arp_smac:
                sm = _one(arp_smac) or src_mac
                sip = _one(arp_sip)
                if sniffer.is_spoofed_arp(sm, sip):
                    return
                if sm and sip:
                    db.upsert_device(sm, sip, vendor=sniffer.vendor_for(sm))
                sniffer._record_packet(now, sm, _one(arp_dmac) or dst_mac,
                                       sip or ip_src, _one(arp_dip) or ip_dst,
                                       "ARP", None, None, length, info)
                return

            src_ip = _one(ip_src) or _one(ipv6_src)
            dst_ip = _one(ip_dst) or _one(ipv6_dst)
            if not (src_ip or dst_ip):
                return
            if sniffer.is_forwarded_copy(src_mac, src_ip):
                return

            def _port(*vals):
                for v in vals:
                    v = _one(v)
                    if v and v.isdigit():
                        return int(v)
                return None

            sport = _port(tsport, usport)
            dport = _port(tdport, udport)
            proto = "IP"
            pinfo = info

            if method:
                proto = "HTTP"
                h = host or dst_ip
                u = uri or ""
                url = f"http://{h}{u}"
                req_headers_txt = _join_lines(req_lines)
                req_body_txt = _decode_body(file_data_hex)
                db.add_http(src_mac, src_ip, dst_ip, h, method, url, ua, ctype or "",
                            frame_no=frame_no, req_headers=req_headers_txt,
                            req_body=req_body_txt)
                self._creds(src_mac, src_ip, h, url, method, req_headers_txt,
                            req_body_txt, ctype or "")
                pinfo = f"{method} {h}{u}".strip()
            elif resp_code or proto_col.upper() == "HTTP":
                proto = "HTTP"
                if resp_code and request_in:
                    resp_headers_txt = _join_lines(resp_lines)
                    resp_body_txt = _decode_body(file_data_hex)
                    db.attach_http_response(request_in, resp_code, resp_headers_txt,
                                            resp_body_txt, ctype or "")
                    req_row = db.http_by_frame(request_in)
                    if req_row:
                        rhost = req_row.get("host") or host or dst_ip
                        rurl = req_row.get("url") or f"http://{rhost}/"
                        rmac = req_row.get("src_mac") or db.mac_for_ip(dst_ip) or ""
                        rip = req_row.get("src_ip") or dst_ip
                        findings = secret_extract.extract_response(
                            rhost, rurl, resp_headers_txt, resp_body_txt, ctype or "")
                        secret_extract.save_findings(findings, rmac, rip, rhost, rurl)
                pinfo = info or (f"HTTP response {resp_code}" if resp_code else "HTTP")
            elif sni:
                proto = "TLS"
                db.add_tls(src_mac, src_ip, dst_ip, sni, dport)
                pinfo = f"Encrypted — TLS ClientHello SNI: {sni}"
            elif proto_col.upper().startswith(("TLS", "SSL")):
                proto = "TLS"
                pinfo = info or f"Encrypted TLS {sport} -> {dport}"
            elif dns_q and dns_resp.lower() in ("false", "0", ""):
                proto = "DNS"
                db.add_dns(src_mac, src_ip, dns_q, server=dst_ip,
                           qtype=_one(dns_qtype))
                pinfo = f"query {dns_q}"
            elif dns_q:
                proto = "DNS"
                raw_ans = (dns_a or "") + US + (dns_aaaa or "")
                answers = [a.strip() for a in raw_ans.replace(",", US).split(US)
                           if a.strip()]
                if answers:
                    client_mac = db.mac_for_ip(dst_ip) or ""
                    db.attach_dns_answers(dns_q, ",".join(answers),
                                          src_mac=client_mac, server=src_ip)
                    pinfo = f"response {dns_q} -> {', '.join(answers)}"
                else:
                    pinfo = f"response {dns_q}"
            elif proto_col.upper() == "TCP" or (tsport or tdport):
                proto = "TCP"
                pinfo = info or f"{sport} -> {dport}"
            elif proto_col.upper() == "UDP" or (usport or udport):
                proto = "UDP"
                pinfo = info or f"{sport} -> {dport}"
            elif "ICMP" in proto_col.upper():
                proto = "ICMP"
            else:
                proto = (proto_col or "IP").upper()

            sniffer._record_packet(now, src_mac, dst_mac, src_ip, dst_ip, proto,
                                   sport, dport, length, pinfo)
        except Exception:
            pass

    def stop(self):
        self.stop_flag.set()
        try:
            if self.proc and self.proc.poll() is None:
                self.proc.terminate()
        except Exception:
            pass
