"""WiFi Network Monitor - Flask web application.

Dashboard for the local WiFi/LAN:
  - Devices (MAC + IP + vendor + hostname + editable friendly name)
  - Websites: plaintext HTTP hosts and HTTPS SNI names, listed separately
  - Live packet capture (protocols, ports, sizes, byte counters)
  - Web traffic: full HTTP URLs + plaintext logins (forms, JSON, multipart,
    Basic/Bearer auth, query strings)
  - DNS lookups ("what they searched")
  - Advanced analytics: protocol mix, top talkers, top ports, destinations,
    timeline, HTTP methods

Run: ./run.sh   ->  URL printed in the terminal (default port 5000)
Only use on networks you own or are authorized to monitor.
"""
import atexit
import json
import os
import shutil
import signal
import threading
import time

from flask import Flask, Response, abort, jsonify, render_template, request

import db
import netinfo
import services
import sniffer
from sniffer import Sniffer, Discovery

app = Flask(__name__)

_state = {"sniffer": None, "discovery": None, "iface": None, "subnet": None,
          "gateway": None, "local_mac": None, "mitm": None}


def _disable_mitm():
    """Stop ARP redirection and restore the real gateway MACs."""
    m = _state.get("mitm")
    _state["mitm"] = None
    if m:
        try:
            m.stop()
            m.join(timeout=4)
        except Exception as e:
            print(f"[mitm] stop: {e}")


atexit.register(_disable_mitm)


def _mitm_status():
    m = _state.get("mitm")
    available = os.geteuid() == 0 and bool(_state.get("iface"))
    if not m:
        return {"active": False, "targets": 0, "gateway": _state.get("gateway"),
                "error": None, "available": available}
    st = m.status()
    st["available"] = available
    return st


def _enable_mitm():
    if os.geteuid() != 0:
        return None
    if _state.get("mitm") and _state["mitm"].is_alive():
        return _state["mitm"]
    iface, subnet = _state.get("iface"), _state.get("subnet")
    if not iface or not subnet:
        return None
    import mitm
    m = mitm.ArpRedirector(iface, subnet, _state.get("gateway"), _state.get("local_mac"))
    m.start()
    _state["mitm"] = m
    return m


@app.after_request
def _no_cache(resp):
    if request.path.startswith("/api/"):
        resp.headers["Cache-Control"] = "no-store, max-age=0"
    return resp


def _make_sniffer(iface):
    engine = os.environ.get("CAPTURE_ENGINE", "auto").strip().lower()
    if engine in ("auto", "tshark") and shutil.which("tshark"):
        try:
            from tshark_engine import TsharkSniffer
            print("[monitor] capture engine: tshark (Wireshark)")
            return TsharkSniffer(iface)
        except Exception as e:
            print(f"[monitor] tshark engine unavailable: {e}")
    print("[monitor] capture engine: scapy")
    return Sniffer(iface)


def start_monitor():
    iface, subnet = netinfo.get_iface_and_subnet()
    if not iface:
        print("[monitor] could not detect network interface")
        return
    _state["iface"], _state["subnet"] = iface, subnet
    local_mac, _local_ips = sniffer.set_local(iface)
    _state["local_mac"] = local_mac
    _state["gateway"] = netinfo.get_gateway(iface)

    # Auto-name this machine's own interface MAC (defaults to the OS username).
    if local_mac and not db.names_map().get(local_mac):
        try:
            import getpass
            local_name = getpass.getuser()
        except Exception:
            local_name = os.environ.get("USER") or "this-device"
        db.set_name(local_mac, local_name)
        print(f"[monitor] naming local device {local_mac} as '{local_name}'")

    s = _make_sniffer(iface)
    s.start()
    _state["sniffer"] = s
    d = Discovery(iface, subnet)
    d.start()
    _state["discovery"] = d
    print(f"[monitor] interface {iface}  subnet {subnet}  gateway {_state['gateway']}  "
          f"root={os.geteuid() == 0}")
    # Capture other LAN devices' traffic through this host (ARP redirect).
    # Enabled by default when running as root; set MITM=0 to disable.
    if os.geteuid() == 0 and os.environ.get("MITM", "1").strip().lower() not in (
            "0", "off", "false", "no"):
        _enable_mitm()
    elif os.environ.get("MITM", "1").strip().lower() in ("0", "off", "false", "no"):
        print("[mitm] LAN full capture disabled (MITM=0)")


def _int(name, default, maximum):
    try:
        return max(1, min(int(request.args.get(name, default)), maximum))
    except Exception:
        return default


def _since():
    try:
        return max(0, int(request.args.get("since", 0)))
    except Exception:
        return 0


def _attach_src_names(rows):
    names = db.names_map()
    for r in rows:
        if "src_mac" in r:
            r["src_name"] = names.get(r["src_mac"], "")
    return rows


def _attach_names(rows):
    names = db.names_map()
    for r in rows:
        if "mac" in r:
            r["name"] = names.get(r["mac"], "")
    return rows


PAGES = {"overview", "users", "social", "live", "devices", "websites", "packets",
         "traffic", "domains", "dns", "logins"}


@app.route("/")
def index():
    return render_template("index.html", page="overview")


@app.route("/<page>")
def page_view(page):
    if page not in PAGES:
        abort(404)
    # /dns is the old URL for the Domains & Apps page; keep it working.
    if page == "dns":
        page = "domains"
    return render_template("index.html", page=page)


DETAIL_TABLES = {"http": "http_events", "packet": "packets", "tls": "tls_events",
                 "dns": "dns_events", "cred": "creds"}


@app.route("/api/detail/<kind>/<int:item_id>")
def api_detail(kind, item_id):
    table = DETAIL_TABLES.get(kind)
    if not table:
        return jsonify({"error": "unknown kind"}), 404
    rows = db.query(f"SELECT * FROM {table} WHERE id=?", (item_id,))
    if not rows:
        return jsonify({"error": "not found"}), 404
    row = rows[0]
    if "src_mac" in row:
        row["src_name"] = db.names_map().get(row["src_mac"], "")
    if kind == "dns":
        row["domain"] = services.base_domain(row.get("query"))
        svc_name, cat = services.classify(row.get("query"))
        row["service"] = svc_name or "Other website"
        row["category"] = cat or "Other"
    return jsonify(row)


@app.route("/api/overview")
def api_overview():
    counts = db.counts()
    running = bool(_state["sniffer"] and _state["sniffer"].is_alive()
                   and not sniffer.LAST_ERROR)
    counts.update({
        "iface": _state.get("iface"),
        "subnet": _state.get("subnet"),
        "gateway": _state.get("gateway"),
        "running": running,
        "error": sniffer.LAST_ERROR,
        "is_root": os.geteuid() == 0,
        "mitm": _mitm_status(),
    })
    return jsonify(counts)


@app.route("/api/live")
def api_live():
    """Real-time website feed: latest visit, recent visits, active sites."""
    limit = _int("limit", 20, 500)
    try:
        window = max(5, min(int(request.args.get("window", 60)), 3600))
    except Exception:
        window = 60
    q = request.args.get("q", "").strip()
    return jsonify(db.live_feed(limit=limit, window=window, q=q, since=_since()))


@app.route("/api/mitm", methods=["GET", "POST"])
def api_mitm():
    """Status/toggle for LAN full capture (ARP redirect of other devices)."""
    if request.method == "POST":
        data = request.get_json(silent=True) or {}
        if bool(data.get("enabled")):
            _enable_mitm()
        else:
            _disable_mitm()
    return jsonify(_mitm_status())


@app.route("/api/names", methods=["GET", "POST"])
def api_names():
    if request.method == "POST":
        data = request.get_json(silent=True) or {}
        db.set_name(data.get("mac", ""), data.get("name", ""))
    return jsonify(db.names_map())


@app.route("/api/devices")
def api_devices():
    q = request.args.get("q", "").strip().lower()
    rows = db.query("SELECT * FROM devices ORDER BY last_seen DESC")
    names = db.names_map()
    if q:
        rows = [r for r in rows
                if q in (r["mac"] or "").lower() or q in (r["ip"] or "").lower()
                or q in (r["hostname"] or "").lower() or q in (r["vendor"] or "").lower()
                or q in (names.get(r["mac"], "")).lower()]
    for r in rows:
        r["name"] = names.get(r["mac"], "")
    return jsonify(rows)


@app.route("/api/clear", methods=["POST"])
def api_clear():
    sniffer.clear_buffers()
    db.clear_all()
    return jsonify({"ok": True})


@app.route("/api/users")
def api_users():
    return jsonify(db.users_overview())


@app.route("/api/user")
def api_user():
    mac = request.args.get("mac", "").strip()
    if not mac:
        return jsonify({"error": "mac required"}), 400
    return jsonify(db.user_profile(mac))


@app.route("/api/services")
def api_services():
    only = request.args.get("social", "").strip().lower() in ("1", "true", "yes")
    return jsonify(db.services_summary(only_social=only))


@app.route("/api/sites")
def api_sites():
    q = request.args.get("q", "").strip()
    kind = request.args.get("kind", "").strip().upper()
    if kind not in ("HTTP", "HTTPS"):
        kind = ""
    src = request.args.get("src", "").strip()
    rows = db.sites(q=q, kind=kind, src=src, since=_since())
    names = db.names_map()
    for r in rows:
        macs = [m for m in (r.get("macs") or "").split(",") if m]
        r["macs"] = macs
        r["devices"] = [names.get(m) or m for m in macs]
    return jsonify(rows)


@app.route("/api/packets")
def api_packets():
    q = request.args.get("q", "").strip().lower()
    proto = request.args.get("proto", "").strip().upper()
    src = request.args.get("src", "").strip()
    since = _since()
    limit = _int("limit", 300, 5000)
    sql = "SELECT * FROM packets"
    conds, args = [], []
    if q:
        conds.append("(LOWER(src_ip) LIKE ? OR LOWER(dst_ip) LIKE ? OR LOWER(src_mac) LIKE ? "
                     "OR LOWER(dst_mac) LIKE ? OR LOWER(info) LIKE ? OR LOWER(proto) LIKE ?)")
        args += [f"%{q}%"] * 6
    if proto:
        conds.append("proto = ?")
        args.append(proto)
    if src:
        conds.append("src_mac = ?")
        args.append(src)
    if since:
        conds.append("ts >= ?")
        args.append(time.time() - since)
    if conds:
        sql += " WHERE " + " AND ".join(conds)
    sql += " ORDER BY ts DESC, id DESC LIMIT ?"
    args.append(limit)
    return jsonify(_attach_src_names(db.query(sql, args)))


@app.route("/api/http")
def api_http():
    q = request.args.get("q", "").strip().lower()
    src = request.args.get("src", "").strip()
    since = _since()
    limit = _int("limit", 300, 2000)
    sql = ("SELECT id, ts, src_mac, src_ip, dst_ip, host, method, url, user_agent, "
           "content_type, frame_no, response_code, resp_content_type, "
           "CASE WHEN COALESCE(LENGTH(req_body),0)+COALESCE(LENGTH(resp_body),0)>0 "
           "THEN 1 ELSE 0 END AS has_body FROM http_events")
    conds, args = [], []
    if q:
        conds.append("(LOWER(url) LIKE ? OR LOWER(host) LIKE ? OR LOWER(method) LIKE ? "
                     "OR LOWER(req_body) LIKE ? OR LOWER(resp_body) LIKE ?)")
        args += [f"%{q}%"] * 5
    if src:
        conds.append("src_mac = ?")
        args.append(src)
    if since:
        conds.append("ts >= ?")
        args.append(time.time() - since)
    if conds:
        sql += " WHERE " + " AND ".join(conds)
    sql += " ORDER BY ts DESC, id DESC LIMIT ?"
    args.append(limit)
    return jsonify(_attach_src_names(db.query(sql, args)))


@app.route("/api/tls")
def api_tls():
    q = request.args.get("q", "").strip().lower()
    src = request.args.get("src", "").strip()
    since = _since()
    limit = _int("limit", 300, 2000)
    sql = "SELECT * FROM tls_events"
    conds, args = [], []
    if q:
        conds.append("(LOWER(sni) LIKE ? OR LOWER(src_ip) LIKE ?)")
        args += [f"%{q}%"] * 2
    if src:
        conds.append("src_mac = ?")
        args.append(src)
    if since:
        conds.append("ts >= ?")
        args.append(time.time() - since)
    if conds:
        sql += " WHERE " + " AND ".join(conds)
    sql += " ORDER BY ts DESC, id DESC LIMIT ?"
    args.append(limit)
    return jsonify(_attach_src_names(db.query(sql, args)))


@app.route("/api/creds")
def api_creds():
    src = request.args.get("src", "").strip()
    kind = request.args.get("kind", "").strip()
    q = request.args.get("q", "").strip().lower()
    since = _since()
    sql = "SELECT * FROM creds"
    conds, args = [], []
    if src:
        conds.append("src_mac = ?")
        args.append(src)
    if kind:
        conds.append("kind = ?")
        args.append(kind)
    if q:
        conds.append("(LOWER(host) LIKE ? OR LOWER(url) LIKE ? OR LOWER(COALESCE(username,'')) LIKE ? "
                     "OR LOWER(COALESCE(password,'')) LIKE ? OR LOWER(COALESCE(value,'')) LIKE ? "
                     "OR LOWER(COALESCE(name,'')) LIKE ? OR LOWER(COALESCE(kind,'')) LIKE ? "
                     "OR LOWER(COALESCE(form_fields,'')) LIKE ? OR LOWER(COALESCE(details,'')) LIKE ? "
                     "OR LOWER(COALESCE(exposure,'')) LIKE ?)")
        args += [f"%{q}%"] * 10
    if since:
        conds.append("COALESCE(last_seen, ts) >= ?")
        args.append(time.time() - since)
    if conds:
        sql += " WHERE " + " AND ".join(conds)
    sql += " ORDER BY COALESCE(last_seen, ts) DESC, id DESC LIMIT 1000"
    return jsonify(_attach_src_names(db.query(sql, args)))


@app.route("/api/domains")
def api_domains():
    """Human-readable websites/domains seen per device with service classification."""
    q = request.args.get("q", "").strip()
    src = request.args.get("src", "").strip()
    cat = request.args.get("cat", "").strip()
    limit = _int("limit", 300, 5000)
    rows = db.domains_summary(q=q, src=src, since=_since(), cat=cat)
    return jsonify(rows[:limit])


@app.route("/api/dns")
def api_dns():
    q = request.args.get("q", "").strip().lower()
    src = request.args.get("src", "").strip()
    since = _since()
    limit = _int("limit", 300, 2000)
    sql, conds, args = "SELECT * FROM dns_events", [], []
    if q:
        conds.append("LOWER(query) LIKE ?")
        args.append(f"%{q}%")
    if src:
        conds.append("src_mac = ?")
        args.append(src)
    if since:
        conds.append("ts >= ?")
        args.append(time.time() - since)
    if conds:
        sql += " WHERE " + " AND ".join(conds)
    sql += " ORDER BY ts DESC, id DESC LIMIT ?"
    args.append(limit)
    rows = _attach_src_names(db.query(sql, args))
    for r in rows:
        info = services.describe(r.get("query"))
        r["domain"] = info["domain"]
        r["service"] = info["service"]
        r["category"] = info["category"]
    return jsonify(rows)


@app.route("/api/stats")
def api_stats():
    s = db.stats()
    names = db.names_map()
    for d in s.get("top_devices", []):
        d["name"] = names.get(d["mac"], "")
    return jsonify(s)


@app.route("/api/export")
def api_export():
    data = {
        "names": db.names_map(),
        "devices": db.query("SELECT * FROM devices ORDER BY last_seen DESC"),
        "packets": db.query("SELECT * FROM packets ORDER BY ts DESC LIMIT 5000"),
        "http": db.query("SELECT * FROM http_events ORDER BY ts DESC LIMIT 5000"),
        "tls": db.query("SELECT * FROM tls_events ORDER BY ts DESC LIMIT 5000"),
        "creds": db.query("SELECT * FROM creds ORDER BY ts DESC LIMIT 1000"),
        "dns": db.query("SELECT * FROM dns_events ORDER BY ts DESC LIMIT 5000"),
    }
    return Response(json.dumps(data, indent=2), mimetype="application/json",
                    headers={"Content-Disposition": "attachment; filename=wifi-monitor-export.json"})


def create_app():
    db.init()
    start_monitor()
    return app


def _free_port(preferred=5000):
    """Return `preferred` if it is free, otherwise the next free port."""
    import socket
    for port in range(preferred, preferred + 100):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                s.bind(("0.0.0.0", port))
                return port
            except OSError:
                continue
    return preferred


def _handle_exit(signum, frame):
    _disable_mitm()
    raise SystemExit(0)


if __name__ == "__main__":
    create_app()
    for _sig in (signal.SIGINT, signal.SIGTERM):
        try:
            signal.signal(_sig, _handle_exit)
        except Exception:
            pass
    preferred = int(os.environ.get("PORT", "5000"))
    port = _free_port(preferred)
    if port != preferred:
        print(f"[monitor] port {preferred} is busy, using {port} instead")
    print(f"[monitor] dashboard: http://localhost:{port}")
    app.run(host="0.0.0.0", port=port, threaded=True, use_reloader=False)
