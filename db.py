"""SQLite storage for the WiFi monitor."""
import hashlib
import os
import sqlite3
import threading
import time

import services as svc

DB_PATH = os.environ.get("WIFI_DB") or os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "wifi_monitor.db")
_lock = threading.Lock()
_conn = None
_pkt_ins = 0
MAX_PACKETS = 20000

# Short-lived read cache: dashboard polls several aggregate endpoints every 2s.
_cache = {}
_cache_lock = threading.Lock()
_MISS = object()


def _cache_get(key):
    now = time.time()
    with _cache_lock:
        entry = _cache.get(key)
        if entry and entry[0] > now:
            return entry[1]
    return _MISS


def _cache_set(key, value, ttl=1.0):
    with _cache_lock:
        _cache[key] = (time.time() + ttl, value)
    return value


def _cache_clear():
    with _cache_lock:
        _cache.clear()


def _connect(path):
    conn = sqlite3.connect(path, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    c = conn.cursor()
    c.executescript("""
    CREATE TABLE IF NOT EXISTS devices (
        mac TEXT PRIMARY KEY,
        ip TEXT,
        hostname TEXT,
        vendor TEXT,
        first_seen REAL,
        last_seen REAL,
        packets INTEGER DEFAULT 0,
        bytes INTEGER DEFAULT 0
    );
    CREATE TABLE IF NOT EXISTS packets (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts REAL,
        src_mac TEXT,
        dst_mac TEXT,
        src_ip TEXT,
        dst_ip TEXT,
        proto TEXT,
        sport INTEGER,
        dport INTEGER,
        length INTEGER,
        info TEXT
    );
    CREATE TABLE IF NOT EXISTS http_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts REAL,
        src_mac TEXT,
        src_ip TEXT,
        dst_ip TEXT,
        host TEXT,
        method TEXT,
        url TEXT,
        user_agent TEXT,
        content_type TEXT,
        frame_no INTEGER DEFAULT 0,
        response_code TEXT DEFAULT '',
        req_headers TEXT DEFAULT '',
        req_body TEXT DEFAULT '',
        resp_headers TEXT DEFAULT '',
        resp_body TEXT DEFAULT '',
        resp_content_type TEXT DEFAULT ''
    );
    CREATE TABLE IF NOT EXISTS tls_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts REAL,
        src_mac TEXT,
        src_ip TEXT,
        dst_ip TEXT,
        sni TEXT,
        dport INTEGER
    );
    CREATE TABLE IF NOT EXISTS creds (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts REAL,
        src_mac TEXT,
        src_ip TEXT,
        host TEXT,
        url TEXT,
        username TEXT,
        password TEXT,
        form_fields TEXT,
        kind TEXT DEFAULT 'Login',
        name TEXT DEFAULT '',
        value TEXT DEFAULT '',
        fingerprint TEXT DEFAULT '',
        first_seen REAL,
        last_seen REAL,
        hits INTEGER DEFAULT 1,
        exposure TEXT DEFAULT '',
        flags TEXT DEFAULT '',
        location TEXT DEFAULT '',
        details TEXT DEFAULT ''
    );
    CREATE TABLE IF NOT EXISTS dns_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts REAL,
        src_mac TEXT,
        src_ip TEXT,
        query TEXT,
        answers TEXT DEFAULT '',
        server TEXT DEFAULT '',
        qtype TEXT DEFAULT ''
    );
    CREATE TABLE IF NOT EXISTS device_names (
        mac TEXT PRIMARY KEY,
        name TEXT,
        updated REAL
    );
    CREATE INDEX IF NOT EXISTS idx_http_ts ON http_events(ts);
    CREATE INDEX IF NOT EXISTS idx_dns_ts ON dns_events(ts);
    CREATE INDEX IF NOT EXISTS idx_pkt_ts ON packets(ts);
    CREATE INDEX IF NOT EXISTS idx_tls_ts ON tls_events(ts);
    CREATE INDEX IF NOT EXISTS idx_dns_query ON dns_events(query);
    CREATE INDEX IF NOT EXISTS idx_dns_mac_ts ON dns_events(src_mac, ts);
    CREATE INDEX IF NOT EXISTS idx_tls_sni ON tls_events(sni);
    CREATE INDEX IF NOT EXISTS idx_tls_mac_ts ON tls_events(src_mac, ts);
    CREATE INDEX IF NOT EXISTS idx_http_host ON http_events(host);
    CREATE INDEX IF NOT EXISTS idx_http_mac_ts ON http_events(src_mac, ts);
    CREATE INDEX IF NOT EXISTS idx_pkt_src_ts ON packets(src_mac, ts);
    CREATE INDEX IF NOT EXISTS idx_pkt_dst ON packets(dst_ip);
    CREATE INDEX IF NOT EXISTS idx_pkt_proto ON packets(proto);
    CREATE INDEX IF NOT EXISTS idx_pkt_dport ON packets(dport);
    CREATE INDEX IF NOT EXISTS idx_dev_ip ON devices(ip);
    """)
    # migrate older databases that lack the new device counters
    cols = {r["name"] for r in c.execute("PRAGMA table_info(devices)")}
    if "packets" not in cols:
        c.execute("ALTER TABLE devices ADD COLUMN packets INTEGER DEFAULT 0")
    if "bytes" not in cols:
        c.execute("ALTER TABLE devices ADD COLUMN bytes INTEGER DEFAULT 0")
    hcols = {r["name"] for r in c.execute("PRAGMA table_info(http_events)")}
    for col, typ in (("frame_no", "INTEGER DEFAULT 0"), ("response_code", "TEXT DEFAULT ''"),
                     ("req_headers", "TEXT DEFAULT ''"), ("req_body", "TEXT DEFAULT ''"),
                     ("resp_headers", "TEXT DEFAULT ''"), ("resp_body", "TEXT DEFAULT ''"),
                     ("resp_content_type", "TEXT DEFAULT ''")):
        if col not in hcols:
            c.execute(f"ALTER TABLE http_events ADD COLUMN {col} {typ}")
    dcols = {r["name"] for r in c.execute("PRAGMA table_info(dns_events)")}
    for col, typ in (("answers", "TEXT DEFAULT ''"), ("server", "TEXT DEFAULT ''"),
                     ("qtype", "TEXT DEFAULT ''")):
        if col not in dcols:
            c.execute(f"ALTER TABLE dns_events ADD COLUMN {col} {typ}")
    ccols = {r["name"] for r in c.execute("PRAGMA table_info(creds)")}
    new_creds_cols = (
        ("kind", "TEXT DEFAULT 'Login'"), ("name", "TEXT DEFAULT ''"),
        ("value", "TEXT DEFAULT ''"), ("fingerprint", "TEXT DEFAULT ''"),
        ("first_seen", "REAL"), ("last_seen", "REAL"),
        ("hits", "INTEGER DEFAULT 1"), ("exposure", "TEXT DEFAULT ''"),
        ("flags", "TEXT DEFAULT ''"), ("location", "TEXT DEFAULT ''"),
        ("details", "TEXT DEFAULT ''"),
    )
    added_cred_cols = False
    for col, typ in new_creds_cols:
        if col not in ccols:
            c.execute(f"ALTER TABLE creds ADD COLUMN {col} {typ}")
            added_cred_cols = True
    if added_cred_cols:
        c.execute("UPDATE creds SET first_seen=COALESCE(first_seen, ts), "
                  "last_seen=COALESCE(last_seen, ts), hits=COALESCE(hits, 1), "
                  "kind=COALESCE(NULLIF(kind, ''), 'Login')")
        # Give legacy rows a stable fingerprint so repeated captures merge.
        for r in c.execute("SELECT id, ts, src_mac, host, username, password, "
                           "form_fields FROM creds WHERE fingerprint IS NULL OR fingerprint=''"):
            src = "|".join(["Login", r["host"] or "", r["src_mac"] or "", "",
                            r["username"] or "", r["password"] or "", ""])
            fp = hashlib.sha256(src.encode()).hexdigest()[:32]
            c.execute("UPDATE creds SET fingerprint=? WHERE id=?", (fp, r["id"]))
    # Credential indexes depend on migrated columns, so create them last.
    c.execute("CREATE INDEX IF NOT EXISTS idx_creds_fp ON creds(fingerprint)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_creds_ts ON creds(ts)")
    conn.commit()
    return conn


def init():
    global _conn, DB_PATH
    try:
        _conn = _connect(DB_PATH)
    except sqlite3.OperationalError as e:
        fallback = os.path.join(os.path.expanduser("~"), ".wifi_monitor.db")
        print(f"[db] {DB_PATH} is not writable ({e}); using {fallback}")
        DB_PATH = fallback
        _conn = _connect(DB_PATH)


def set_name(mac, name):
    """Assign (or clear, when name is empty) a friendly name to a MAC address."""
    mac = (mac or "").strip().lower()
    name = (name or "").strip()
    if not mac:
        return
    with _lock:
        if name:
            _conn.execute(
                "INSERT INTO device_names (mac,name,updated) VALUES (?,?,?) "
                "ON CONFLICT(mac) DO UPDATE SET name=excluded.name, updated=excluded.updated",
                (mac, name[:80], time.time()))
        else:
            _conn.execute("DELETE FROM device_names WHERE mac=?", (mac,))
        _conn.commit()
    _cache_clear()


def names_map():
    with _lock:
        return {r["mac"]: r["name"] for r in
                _conn.execute("SELECT mac,name FROM device_names")}


def _exec(sql, args=()):
    with _lock:
        _conn.execute(sql, args)
        _conn.commit()


def upsert_device(mac, ip, hostname=None, vendor=None, packets=0, bytes_=0):
    now = time.time()
    with _lock:
        row = _conn.execute("SELECT 1 FROM devices WHERE mac=?", (mac,)).fetchone()
        if row:
            _conn.execute(
                "UPDATE devices SET ip=COALESCE(?,ip), hostname=COALESCE(?,hostname), "
                "vendor=COALESCE(?,vendor), last_seen=?, "
                "packets=COALESCE(packets,0)+?, bytes=COALESCE(bytes,0)+? WHERE mac=?",
                (ip, hostname, vendor, now, packets, bytes_, mac))
        else:
            _conn.execute(
                "INSERT INTO devices (mac, ip, hostname, vendor, first_seen, last_seen, packets, bytes) "
                "VALUES (?,?,?,?,?,?,?,?)",
                (mac, ip, hostname, vendor, now, now, packets, bytes_))
        _conn.commit()


def add_packets(rows):
    """Batch-insert packet summaries and prune old rows."""
    global _pkt_ins
    if not rows:
        return
    with _lock:
        _conn.executemany(
            "INSERT INTO packets (ts,src_mac,dst_mac,src_ip,dst_ip,proto,sport,dport,length,info) "
            "VALUES (?,?,?,?,?,?,?,?,?,?)", rows)
        _pkt_ins += len(rows)
        if _pkt_ins >= 500:
            _pkt_ins = 0
            max_id = _conn.execute("SELECT COALESCE(MAX(id),0) FROM packets").fetchone()[0]
            if max_id > MAX_PACKETS:
                _conn.execute("DELETE FROM packets WHERE id <= ?", (max_id - MAX_PACKETS,))
        _conn.commit()


def add_http(src_mac, src_ip, dst_ip, host, method, url, user_agent, content_type,
             frame_no=0, req_headers="", req_body=""):
    with _lock:
        cur = _conn.execute(
            "INSERT INTO http_events (ts,src_mac,src_ip,dst_ip,host,method,url,user_agent,"
            "content_type,frame_no,req_headers,req_body) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (time.time(), src_mac, src_ip, dst_ip, host, method, url, user_agent, content_type,
             frame_no, req_headers, req_body))
        _conn.commit()
        return cur.lastrowid


def attach_http_response(frame_no, code, resp_headers, resp_body, resp_content_type):
    """Attach a captured HTTP response to its request row (matched by frame)."""
    with _lock:
        cur = _conn.execute(
            "UPDATE http_events SET response_code=?, resp_headers=?, resp_body=?, "
            "resp_content_type=? WHERE frame_no=? AND (response_code IS NULL OR response_code='')",
            (code, resp_headers, resp_body, resp_content_type, frame_no))
        _conn.commit()
        return cur.rowcount


def add_tls(src_mac, src_ip, dst_ip, sni, dport):
    _exec("INSERT INTO tls_events (ts,src_mac,src_ip,dst_ip,sni,dport) VALUES (?,?,?,?,?,?)",
          (time.time(), src_mac, src_ip, dst_ip, sni, dport))


def _cred_fingerprint(kind, host, src_mac, name, username, password, value, form_fields):
    """Stable key so repeated captures of the same secret update one row."""
    kind = kind or "Login"
    if kind in ("JWT", "API Key", "Bearer Token", "Token", "Secret", "Auth Token"):
        src = "|".join([kind, host or "", src_mac or "", username or "",
                        password or "", value or ""])
    elif kind in ("Cookie", "Session Cookie", "Auth Cookie", "Session ID"):
        src = "|".join([kind, host or "", src_mac or "", name or "", value or ""])
    else:
        # For logins the changing CSRF fields must not create duplicates;
        # generic form data is keyed by its full field list.
        fields = "" if (username or password or value) else (form_fields or "")
        src = "|".join([kind, host or "", src_mac or "", name or "",
                        username or "", password or "", value or "", fields])
    return hashlib.sha256(src.encode("utf-8", "replace")).hexdigest()[:32]


def add_cred(src_mac, src_ip, host, url, username, password, form_fields,
             kind="Login", name="", value="", exposure="", flags="",
             location="", details=""):
    """Insert a finding or bump hits/last_seen if the same secret repeats."""
    now = time.time()
    kind = (kind or "Login").strip()
    host = (host or "").strip()
    src_mac = (src_mac or "").strip()
    name = (name or "").strip()
    username = username or ""
    password = password or ""
    value = value or ""
    form_fields = form_fields or ""
    fp = _cred_fingerprint(kind, host, src_mac, name, username, password, value, form_fields)
    with _lock:
        row = _conn.execute("SELECT id FROM creds WHERE fingerprint=? ORDER BY id LIMIT 1",
                            (fp,)).fetchone()
        if row:
            _conn.execute(
                "UPDATE creds SET ts=?, last_seen=?, hits=COALESCE(hits,1)+1, "
                "src_ip=COALESCE(NULLIF(?,''), src_ip), "
                "url=COALESCE(NULLIF(?,''), url), "
                "form_fields=COALESCE(NULLIF(?,''), form_fields), "
                "exposure=COALESCE(NULLIF(?,''), exposure), "
                "flags=COALESCE(NULLIF(?,''), flags), "
                "details=COALESCE(NULLIF(?,''), details) WHERE id=?",
                (now, now, src_ip or "", url or "", form_fields, exposure,
                 flags, details, row["id"]))
            _conn.commit()
            return row["id"]
        cur = _conn.execute(
            "INSERT INTO creds (ts, src_mac, src_ip, host, url, username, password, "
            "form_fields, kind, name, value, fingerprint, first_seen, last_seen, hits, "
            "exposure, flags, location, details) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (now, src_mac, src_ip or "", host, url or "", username, password,
             form_fields, kind, name, value, fp, now, now, 1, exposure, flags,
             location, details))
        _conn.commit()
        _cache_clear()
        return cur.lastrowid


def http_by_frame(frame_no):
    """Look up the HTTP request row linked to a response frame."""
    if not frame_no:
        return None
    with _lock:
        r = _conn.execute(
            "SELECT host, url, src_mac, src_ip, method FROM http_events "
            "WHERE frame_no=? ORDER BY id DESC LIMIT 1", (frame_no,)).fetchone()
        return dict(r) if r else None


def add_dns(src_mac, src_ip, query, server="", qtype="", answers=""):
    """Store a DNS lookup (mDNS/SSDP plumbing noise is ignored)."""
    query = (query or "").strip().rstrip(".")
    if not query or svc.is_technical_domain(query):
        return
    _exec("INSERT INTO dns_events (ts,src_mac,src_ip,query,answers,server,qtype) "
          "VALUES (?,?,?,?,?,?,?)",
          (time.time(), src_mac or "", src_ip or "", query, answers or "",
           server or "", str(qtype or "")))


def attach_dns_answers(query, answers, src_mac=None, server=""):
    """Attach resolved IPs to the latest matching DNS query row."""
    query = (query or "").strip().rstrip(".")
    answers = answers or ""
    if not query or not answers or svc.is_technical_domain(query):
        return
    now = time.time()
    with _lock:
        if src_mac:
            cur = _conn.execute(
                "UPDATE dns_events SET answers=? WHERE id = ("
                "SELECT id FROM dns_events WHERE query=? AND src_mac=? AND ts>=? "
                "AND (answers IS NULL OR answers='') ORDER BY ts DESC LIMIT 1)",
                (answers, query, src_mac, now - 60))
        else:
            cur = _conn.execute(
                "UPDATE dns_events SET answers=? WHERE id = ("
                "SELECT id FROM dns_events WHERE query=? AND ts>=? "
                "AND (answers IS NULL OR answers='') ORDER BY ts DESC LIMIT 1)",
                (answers, query, now - 60))
        if cur.rowcount == 0:
            _conn.execute(
                "INSERT INTO dns_events (ts,src_mac,src_ip,query,answers,server,qtype) "
                "VALUES (?,?,?,?,?,?,?)",
                (now, src_mac or "", "", query, answers, server or "", ""))
        _conn.commit()


def mac_for_ip(ip):
    """Best-effort IP -> MAC lookup from captured devices."""
    if not ip:
        return None
    with _lock:
        r = _conn.execute(
            "SELECT mac FROM devices WHERE ip=? AND mac IS NOT NULL AND mac != '' "
            "ORDER BY last_seen DESC LIMIT 1", (ip,)).fetchone()
        return r["mac"] if r else None


def query(sql, args=()):
    with _lock:
        return [dict(r) for r in _conn.execute(sql, args).fetchall()]


def clear_all():
    """Delete all captured data (device names are kept as configuration)."""
    with _lock:
        for t in ("packets", "http_events", "tls_events", "creds", "dns_events", "devices"):
            _conn.execute(f"DELETE FROM {t}")
        try:
            _conn.execute("DELETE FROM sqlite_sequence WHERE name IN "
                          "('packets','http_events','tls_events','creds','dns_events')")
        except Exception:
            pass
        _conn.commit()
    _cache_clear()


def counts():
    cached = _cache_get("counts")
    if cached is not _MISS:
        return dict(cached)
    with _lock:
        c = _conn.cursor()

        def one(q):
            r = c.execute(q).fetchone()
            return r[0] if r else 0

        # Unique readable website domains across all sources (not raw DNS names).
        hosts = [r[0] for r in c.execute(
            "SELECT query AS h FROM dns_events WHERE query IS NOT NULL AND query != '' "
            "UNION SELECT host AS h FROM http_events WHERE host IS NOT NULL AND host != '' "
            "UNION SELECT sni AS h FROM tls_events WHERE sni IS NOT NULL AND sni != ''")]
        domains = {svc.base_domain(h) for h in hosts
                   if h and not svc.is_technical_domain(h) and svc.base_domain(h)}
        result = {
            "devices": one("SELECT COUNT(*) FROM devices"),
            "http": one("SELECT COUNT(*) FROM http_events"),
            "tls": one("SELECT COUNT(*) FROM tls_events"),
            "packets": one("SELECT COUNT(*) FROM packets"),
            "creds": one("SELECT COUNT(*) FROM creds"),
            "dns": one("SELECT COUNT(*) FROM dns_events"),
            "domains": len(domains),
            "bytes": one("SELECT COALESCE(SUM(bytes),0) FROM devices"),
        }
    return _cache_set("counts", result, ttl=1.0)


_VIA_LABEL = {"dns_events": "Domain", "http_events": "HTTP", "tls_events": "HTTPS"}
_VIA_ORDER = {"HTTP": 0, "HTTPS": 1, "Domain": 2, "DNS": 2}


def _domain_rows(c, src=None, since=0):
    """Per-device, per-hostname activity merged from DNS, HTTP and TLS tables."""
    rows = []
    for table, col in (("dns_events", "query"), ("http_events", "host"),
                       ("tls_events", "sni")):
        sql = (f"SELECT src_mac, {col} AS host, COUNT(*) AS hits, MAX(ts) AS last_seen, "
               f"MIN(ts) AS first_seen FROM {table} "
               f"WHERE {col} IS NOT NULL AND {col} != ''")
        args = []
        if src:
            sql += " AND src_mac = ?"
            args.append(src)
        if since:
            sql += " AND ts >= ?"
            args.append(since)
        sql += f" GROUP BY src_mac, {col}"
        for r in c.execute(sql, args):
            rows.append((r["src_mac"] or "", r["host"], r["hits"],
                         r["last_seen"] or 0, r["first_seen"] or 0, table))
    return rows


def _aggregate_domains(rows):
    """Group raw hostnames into readable base domains with service/category labels."""
    agg = {}
    for mac, host, hits, last_seen, first_seen, table in rows:
        if svc.is_technical_domain(host):
            continue
        info = svc.describe(host)
        base = info["domain"]
        if not base:
            continue
        base_info = svc.describe(base)
        if base_info["known"]:
            svc_name, svc_cat = base_info["service"], base_info["category"]
        else:
            svc_name, svc_cat = info["service"], info["category"]
        e = agg.get(base)
        if e is None:
            e = {"domain": base, "site": base, "service": svc_name,
                 "category": svc_cat, "hits": 0, "last_seen": 0,
                 "first_seen": 0, "macs": set(), "via": set(), "hosts": {}}
            agg[base] = e
        elif info["known"] and e["service"] == "Other website":
            e["service"], e["category"] = info["service"], info["category"]
        if mac:
            e["macs"].add(mac)
        e["via"].add(_VIA_LABEL.get(table, table))
        e["hits"] += hits
        e["last_seen"] = max(e["last_seen"], last_seen or 0)
        fs = first_seen or last_seen or 0
        if fs and (e["first_seen"] == 0 or fs < e["first_seen"]):
            e["first_seen"] = fs
        h = e["hosts"].get(host)
        if h is None:
            e["hosts"][host] = {"host": host, "hits": hits, "last_seen": last_seen or 0}
        else:
            h["hits"] += hits
            h["last_seen"] = max(h["last_seen"], last_seen or 0)
    out = []
    for e in agg.values():
        e["macs"] = sorted(e["macs"])
        e["via"] = sorted(e["via"], key=lambda v: _VIA_ORDER.get(v, 9))
        e["kind"] = "HTTPS" if "HTTPS" in e["via"] else ("HTTP" if "HTTP" in e["via"] else "Domain")
        e["hosts"] = sorted(e["hosts"].values(), key=lambda h: (h["last_seen"], h["hits"]),
                            reverse=True)
        out.append(e)
    out.sort(key=lambda r: (r["last_seen"], r["hits"]), reverse=True)
    return out


def _service_rows(rows):
    return [(host, hits, last_seen, [mac] if mac else [])
            for mac, host, hits, last_seen, _first, _table in rows]


def domains_summary(q="", src="", since=0, cat=""):
    """Readable domains seen across DNS lookups, HTTP hosts and HTTPS SNI."""
    q = (q or "").strip().lower()
    cat = (cat or "").strip()
    since_bucket = int(time.time() - since) // 2 if since else 0
    ck = ("domains_summary", q, src, cat, since_bucket)
    cached = _cache_get(ck)
    if cached is not _MISS:
        return cached
    names = names_map()
    start = time.time() - since if since else 0
    with _lock:
        rows = _domain_rows(_conn.cursor(), src=src, since=start)
    out = _aggregate_domains(rows)
    result = []
    for d in out:
        if cat and d["category"] != cat:
            continue
        if q:
            blob = " ".join([d["domain"], d["service"], d["category"]] +
                            [h["host"] for h in d["hosts"]]).lower()
            if q not in blob:
                continue
        d["devices"] = [names.get(m) or m for m in d["macs"]]
        result.append(d)
    return _cache_set(ck, result, ttl=1.0)


def stats():
    cached = _cache_get("stats")
    if cached is not _MISS:
        return cached
    now = time.time()
    names = names_map()
    with _lock:
        c = _conn.cursor()
        protos = [dict(r) for r in c.execute(
            "SELECT proto, COUNT(*) AS packets, COALESCE(SUM(length),0) AS bytes "
            "FROM packets GROUP BY proto ORDER BY bytes DESC")]
        top_devs = [dict(r) for r in c.execute(
            "SELECT mac, ip, hostname, vendor, packets, bytes FROM devices "
            "ORDER BY bytes DESC LIMIT 10")]
        top_ports = [dict(r) for r in c.execute(
            "SELECT dport, proto, COUNT(*) AS hits FROM packets WHERE dport IS NOT NULL "
            "GROUP BY dport, proto ORDER BY hits DESC LIMIT 10")]
        top_dest = [dict(r) for r in c.execute(
            "SELECT dst_ip, COUNT(*) AS hits, COALESCE(SUM(length),0) AS bytes FROM packets "
            "WHERE dst_ip IS NOT NULL AND dst_ip != '' GROUP BY dst_ip "
            "ORDER BY bytes DESC LIMIT 10")]
        timeline = [dict(r) for r in c.execute(
            "SELECT CAST(ts/10 AS INTEGER)*10 AS bucket, COUNT(*) AS packets, "
            "COALESCE(SUM(length),0) AS bytes FROM packets WHERE ts >= ? "
            "GROUP BY bucket ORDER BY bucket", (now - 300,))]
        methods = [dict(r) for r in c.execute(
            "SELECT method, COUNT(*) AS hits FROM http_events GROUP BY method "
            "ORDER BY hits DESC")]
        rows = _domain_rows(c)

    domains = _aggregate_domains(rows)
    top_domains = [{"domain": d["domain"], "host": d["domain"], "site": d["domain"],
                    "service": d["service"], "category": d["category"],
                    "hits": d["hits"], "last_seen": d["last_seen"],
                    "devices": len(d["macs"])}
                   for d in sorted(domains, key=lambda x: (x["hits"], x["last_seen"]),
                                   reverse=True)[:15]]
    top_services = sorted(_build_services(_service_rows(rows), names),
                          key=lambda x: (x["hits"], x["last_seen"]), reverse=True)[:15]
    result = {"protocols": protos, "top_devices": top_devs, "top_sites": top_domains,
              "top_domains": top_domains, "top_services": top_services,
              "top_dns": top_domains, "top_ports": top_ports, "top_dest": top_dest,
              "timeline": timeline, "methods": methods}
    return _cache_set("stats", result, ttl=1.0)


def live_feed(limit=20, window=60, q="", since=0):
    """Real-time website activity: latest visit, recent visits, active sites.

    Merges HTTP hosts, TLS SNI and DNS lookups, collapses hostnames to the
    readable base domain, attaches device names and service labels, and
    de-duplicates repeated hits per (domain, device).
    """
    limit = max(1, min(int(limit or 20), 500))
    now = time.time()
    cutoff = now - since if since else 0
    names = names_map()
    events = []
    with _lock:
        c = _conn.cursor()
        queries = (
            ("HTTP", "SELECT ts, src_mac, src_ip, host, method, url, response_code "
                     "FROM http_events WHERE host IS NOT NULL AND host != ''"),
            ("HTTPS", "SELECT ts, src_mac, src_ip, sni AS host, dport "
                      "FROM tls_events WHERE sni IS NOT NULL AND sni != ''"),
            ("DNS", "SELECT ts, src_mac, src_ip, query AS host, answers, server, qtype "
                    "FROM dns_events WHERE query IS NOT NULL AND query != ''"),
        )
        per_table = max(limit * 8, 400)
        for via, base_sql in queries:
            sql = base_sql
            args = []
            if cutoff:
                sql += " AND ts >= ?"
                args.append(cutoff)
            sql += " ORDER BY ts DESC LIMIT ?"
            args.append(per_table)
            for r in c.execute(sql, args):
                events.append((via, dict(r)))
    events.sort(key=lambda x: x[1].get("ts") or 0, reverse=True)

    recent, seen = [], set()
    for via, r in events:
        host = (r.get("host") or "").strip().rstrip(".").lower()
        if not host or svc.is_technical_domain(host):
            continue
        info = svc.describe(host)
        domain = info["domain"]
        if not domain:
            continue
        mac = r.get("src_mac") or ""
        key = (domain, mac)
        if key in seen:
            continue
        seen.add(key)
        item = {
            "ts": r.get("ts") or 0,
            "domain": domain,
            "host": host,
            "site": host,
            "service": info["service"],
            "category": info["category"],
            "via": via,
            "src_mac": mac,
            "src_name": names.get(mac, ""),
            "src_ip": r.get("src_ip") or "",
            "background": svc.is_tracker(domain),
        }
        if via == "DNS":
            item["answers"] = r.get("answers") or ""
            item["server"] = r.get("server") or ""
            item["qtype"] = r.get("qtype") or ""
        elif via == "HTTP":
            item["method"] = r.get("method") or ""
            item["url"] = r.get("url") or ""
            item["response_code"] = r.get("response_code") or ""
        else:
            item["dport"] = r.get("dport")
        recent.append(item)
        if len(recent) >= limit:
            break

    q = (q or "").strip().lower()
    if q:
        recent = [x for x in recent
                  if q in " ".join([x["domain"], x["host"], x["service"], x["category"],
                                    x["src_name"], x["src_mac"], x["src_ip"]]).lower()]
    # Headline: latest real website, skipping background ad/telemetry lookups
    # when a real visit exists in the recent window.
    latest = next((x for x in recent if not x.get("background")),
                  recent[0] if recent else None)

    active = {}
    wcut = now - max(1, int(window or 60))
    for via, r in events:
        ts = r.get("ts") or 0
        if ts < wcut:
            continue
        host = (r.get("host") or "").strip().rstrip(".").lower()
        if not host or svc.is_technical_domain(host):
            continue
        info = svc.describe(host)
        domain = info["domain"]
        if not domain:
            continue
        e = active.get(domain)
        if e is None:
            e = {"domain": domain, "service": info["service"], "category": info["category"],
                 "hits": 0, "last_seen": ts, "first_seen": ts,
                 "macs": set(), "via": set(), "hosts": set()}
            active[domain] = e
        elif info["known"] and e["service"] == "Other website":
            e["service"], e["category"] = info["service"], info["category"]
        e["hits"] += 1
        e["last_seen"] = max(e["last_seen"], ts)
        e["first_seen"] = min(e["first_seen"], ts)
        if r.get("src_mac"):
            e["macs"].add(r["src_mac"])
        e["via"].add(via)
        e["hosts"].add(host)
    active_list = []
    for e in active.values():
        macs = sorted(e["macs"])
        e["macs"] = macs
        e["devices"] = [names.get(m) or m for m in macs]
        e["via"] = sorted(e["via"], key=lambda v: _VIA_ORDER.get(v, 9))
        e["hosts"] = sorted(e["hosts"])[:5]
        active_list.append(e)
    active_list.sort(key=lambda x: (x["last_seen"], x["hits"]), reverse=True)
    real_active = [x for x in active_list if not svc.is_tracker(x["domain"])]
    if real_active:
        active_list = real_active
    return {"latest": latest, "recent": recent, "active": active_list}


def sites(q="", kind="", src="", since=0):
    """Combined website list from plaintext HTTP hosts and HTTPS SNI names."""
    now = time.time()
    q = (q or "").strip().lower()
    out = []
    with _lock:
        c = _conn.cursor()
        if kind in ("", "HTTP"):
            sql = ("SELECT host AS site, COUNT(*) AS hits, MAX(ts) AS last_seen, "
                   "MIN(ts) AS first_seen, GROUP_CONCAT(DISTINCT src_mac) AS macs "
                   "FROM http_events WHERE host IS NOT NULL AND host != ''")
            args = []
            if q:
                sql += " AND LOWER(host) LIKE ?"
                args.append(f"%{q}%")
            if src:
                sql += " AND src_mac = ?"
                args.append(src)
            if since:
                sql += " AND ts >= ?"
                args.append(now - since)
            sql += " GROUP BY host"
            for r in c.execute(sql, args):
                d = dict(r)
                d["kind"] = "HTTP"
                out.append(d)
        if kind in ("", "HTTPS"):
            sql = ("SELECT sni AS site, COUNT(*) AS hits, MAX(ts) AS last_seen, "
                   "MIN(ts) AS first_seen, GROUP_CONCAT(DISTINCT src_mac) AS macs "
                   "FROM tls_events WHERE sni IS NOT NULL AND sni != ''")
            args = []
            if q:
                sql += " AND LOWER(sni) LIKE ?"
                args.append(f"%{q}%")
            if src:
                sql += " AND src_mac = ?"
                args.append(src)
            if since:
                sql += " AND ts >= ?"
                args.append(now - since)
            sql += " GROUP BY sni"
            for r in c.execute(sql, args):
                d = dict(r)
                d["kind"] = "HTTPS"
                out.append(d)
    out.sort(key=lambda r: (r.get("last_seen") or 0, r.get("hits") or 0), reverse=True)
    for r in out:
        info = svc.describe(r["site"])
        r["domain"] = info["domain"]
        r["service"] = info["service"]
        r["category"] = info["category"]
    return out


def _build_services(domain_rows, names):
    """Aggregate (domain, hits, last_seen, macs) rows into classified services."""
    agg = {}
    for domain, hits, last_seen, macs in domain_rows:
        service, category = svc.classify(domain)
        if not service:
            continue
        base = svc.base_domain(domain) or domain
        e = agg.get(service)
        if e is None:
            e = {"service": service, "category": category, "hits": 0,
                 "last_seen": 0, "domains": {}, "macs": set()}
            agg[service] = e
        e["hits"] += hits
        if (last_seen or 0) > e["last_seen"]:
            e["last_seen"] = last_seen or 0
        d = e["domains"].get(base)
        if d is None:
            e["domains"][base] = {"domain": base, "hits": hits,
                                  "last_seen": last_seen or 0}
        else:
            d["hits"] += hits
            d["last_seen"] = max(d["last_seen"], last_seen or 0)
        e["macs"].update(macs or [])
    out = []
    for e in agg.values():
        e["macs"] = sorted(e["macs"])
        e["devices"] = [names.get(m) or m for m in e["macs"]]
        e["domains"] = sorted(e["domains"].values(), key=lambda d: d["hits"], reverse=True)
        out.append(e)
    out.sort(key=lambda r: (r["last_seen"], r["hits"]), reverse=True)
    return out


def services_summary(only_social=False):
    """Classified services (social media, messaging, video, ...) across all devices."""
    ck = ("services_summary", bool(only_social))
    cached = _cache_get(ck)
    if cached is not _MISS:
        return cached
    names = names_map()
    with _lock:
        rows = _domain_rows(_conn.cursor())
    out = _build_services(_service_rows(rows), names)
    if only_social:
        out = [x for x in out if x["category"] in svc.SOCIAL_CATEGORIES]
    return _cache_set(ck, out, ttl=1.5)


def users_overview():
    """List every device/user with readable domains and services used."""
    names = names_map()
    with _lock:
        c = _conn.cursor()
        devs = [dict(r) for r in c.execute("SELECT * FROM devices ORDER BY last_seen DESC")]
        rows = _domain_rows(c)
        dns_n = {r["src_mac"]: r["n"] for r in c.execute(
            "SELECT src_mac, COUNT(*) AS n FROM dns_events GROUP BY src_mac")}
        pkt_n = {r["src_mac"]: r["n"] for r in c.execute(
            "SELECT src_mac, COUNT(*) AS n FROM packets GROUP BY src_mac")}
        cred_n = {r["src_mac"]: r["n"] for r in c.execute(
            "SELECT src_mac, COUNT(*) AS n FROM creds GROUP BY src_mac")}
    rows_by_mac = {}
    for row in rows:
        rows_by_mac.setdefault(row[0], []).append(row)
    for d in devs:
        mac = d["mac"]
        myrows = rows_by_mac.get(mac, [])
        merged = _aggregate_domains(myrows)
        svcs = _build_services(_service_rows(myrows), names)
        d["name"] = names.get(mac, "")
        d["random_mac"] = svc.is_randomized_mac(mac)
        d["websites"] = len(merged)
        d["domains"] = len(merged)
        d["services"] = [{"service": s["service"], "category": s["category"]} for s in svcs]
        d["social"] = [s["service"] for s in svcs
                       if s["category"] in svc.SOCIAL_CATEGORIES]
        d["top_domains"] = [{"domain": x["domain"], "service": x["service"],
                             "category": x["category"], "hits": x["hits"],
                             "last_seen": x["last_seen"]} for x in merged[:8]]
        d["dns"] = dns_n.get(mac, 0)
        d["packet_rows"] = pkt_n.get(mac, 0)
        d["creds"] = cred_n.get(mac, 0)
    return devs


def user_profile(mac):
    """Full analysis for one user/device: websites/domains, services, timeline, logins."""
    names = names_map()
    now = time.time()
    with _lock:
        c = _conn.cursor()
        row = c.execute("SELECT * FROM devices WHERE mac=?", (mac,)).fetchone()
        dev = dict(row) if row else {
            "mac": mac, "ip": None, "hostname": None, "vendor": None,
            "packets": 0, "bytes": 0}
        dev["name"] = names.get(mac, "")
        dev["random_mac"] = svc.is_randomized_mac(mac)
        rows = _domain_rows(c, src=mac)
        dns_sites = [dict(r) for r in c.execute(
            "SELECT query AS site, COUNT(*) AS hits, MAX(ts) AS last_seen FROM dns_events "
            "WHERE src_mac=? AND query IS NOT NULL AND query != '' GROUP BY query "
            "ORDER BY last_seen DESC LIMIT 100", (mac,))]
        timeline = [dict(r) for r in c.execute(
            "SELECT CAST(ts/60 AS INTEGER)*60 AS bucket, COUNT(*) AS packets, "
            "COALESCE(SUM(length),0) AS bytes FROM packets WHERE src_mac=? AND ts >= ? "
            "GROUP BY bucket ORDER BY bucket", (mac, now - 3600))]
        ports = [dict(r) for r in c.execute(
            "SELECT dport, proto, COUNT(*) AS hits FROM packets WHERE src_mac=? "
            "AND dport IS NOT NULL GROUP BY dport, proto ORDER BY hits DESC LIMIT 10", (mac,))]
        http_events = [dict(r) for r in c.execute(
            "SELECT * FROM http_events WHERE src_mac=? ORDER BY ts DESC, id DESC LIMIT 100", (mac,))]
        tls_events = [dict(r) for r in c.execute(
            "SELECT * FROM tls_events WHERE src_mac=? ORDER BY ts DESC, id DESC LIMIT 100", (mac,))]
        dns_events = [dict(r) for r in c.execute(
            "SELECT * FROM dns_events WHERE src_mac=? ORDER BY ts DESC, id DESC LIMIT 100", (mac,))]
        packets = [dict(r) for r in c.execute(
            "SELECT * FROM packets WHERE src_mac=? ORDER BY ts DESC, id DESC LIMIT 100", (mac,))]
        creds = [dict(r) for r in c.execute(
            "SELECT * FROM creds WHERE src_mac=? ORDER BY ts DESC, id DESC LIMIT 100", (mac,))]

        def cnt(table):
            r = c.execute(f"SELECT COUNT(*) FROM {table} WHERE src_mac=?", (mac,)).fetchone()
            return r[0] if r else 0

        counts = {
            "packets": cnt("packets"),
            "bytes": dev.get("bytes") or 0,
            "dns": cnt("dns_events"),
            "http": cnt("http_events"),
            "tls": cnt("tls_events"),
            "creds": cnt("creds"),
        }
    websites = _aggregate_domains(rows)
    user_services = _build_services(_service_rows(rows), {})
    counts["websites"] = len(websites)
    counts["domains"] = len(websites)
    counts["services"] = len(user_services)
    for r in dns_sites:
        info = svc.describe(r["site"])
        r["domain"] = info["domain"]
        r["service"] = info["service"]
        r["category"] = info["category"]
    dns_sites.sort(key=lambda r: (r.get("last_seen") or 0, r.get("hits") or 0), reverse=True)
    social_services = [s for s in user_services
                       if s["category"] in svc.SOCIAL_CATEGORIES]
    return {"device": dev, "websites": websites, "services": user_services,
            "social_services": social_services, "dns": dns_sites,
            "http_events": http_events, "tls_events": tls_events,
            "dns_events": dns_events, "packets": packets, "creds": creds,
            "timeline": timeline, "ports": ports, "counts": counts}
