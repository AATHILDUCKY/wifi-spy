# WiFi Monitor — Local Network Activity Dashboard

Flask web app that monitors devices and traffic on your local WiFi/Ethernet network
and shows everything in one modern, real-time dashboard.

## Capture engine

- **Primary: Wireshark `tshark`** (streaming field extraction + TCP reassembly for
  HTTP, TLS SNI, DNS, ARP, credentials; captures **IPv4 and IPv6**). `tshark`/`dumpcap`
  are system tools, not pip packages.
- **Fallback: `scapy`** (used automatically if `tshark` is missing, or set
  `CAPTURE_ENGINE=scapy`).
- Works without sudo when the user is in the `wireshark` group (dumpcap has
  `cap_net_raw`); otherwise `run.sh` re-runs itself with sudo.

## Features

- **Live Website Bar (top of every page)** — shows the **last visited website**
  (real base domain + service + device + via HTTP/HTTPS/DNS + time) and a
  rolling list of recent website visits; refreshes every 2 seconds
- **Live Websites tab** — real-time visit feed (time, website base domain, host,
  service, category, device, via, resolved IP / method / port) with filters
- **Overview** — live websites currently active (last 60s), live protocol mix,
  traffic timeline (last 5 min), top talkers, top websites, top DNS queries,
  top ports, top destinations, HTTP methods
- **Users** — clickable user/device cards; open any user to see their websites
  (HTTP + HTTPS SNI), recent HTTP requests, recent HTTPS connections, recent
  captured packets (with Details), DNS queries, 1-hour activity timeline, traffic
  counters and captured logins
- **Social Media** — domain→service classification (Instagram, Facebook, WhatsApp,
  YouTube, TikTok, X, Snapchat, Telegram, Discord, Reddit, LinkedIn, ...) from DNS
  queries, HTTP hosts and TLS SNI; shows domain names, hit counts, last seen and
  devices; switch between "Social / Messaging / Video / Music" and "All services".
  Each user's detail page also lists the services they used.
- **Clear All Data** button (top-right) — wipes captured devices/packets/websites/
  DNS/logins after confirmation (`POST /api/clear`); device names are kept

## Device → person attribution methodology

The monitor attributes activity to a **device identity**, then to a **person label**:

1. **MAC address** = primary device key (from ARP, Ethernet frames, tshark eth.src).
2. **IP ↔ MAC** mapping from ARP / kernel neighbour table / captured frames.
3. **Vendor** from MAC OUI prefix; **randomized MAC** flagged when the
   locally-administered bit is set (privacy MACs rotate and may not identify a
   device across sessions).
4. **Hostname** from reverse DNS and DHCP option 12.
5. **Person label** — a friendly name assigned to the MAC in the Devices tab (the
   local machine is auto-labelled with the OS username, e.g. `ducky`). Passive
   traffic cannot know a real human identity by itself.
6. **Services/websites** — DNS queries, HTTP Host/URLs and TLS SNI are linked to
   the source MAC and then classified into services (see `services.py`).
- **Devices** — MAC + IP + vendor + hostname (root-free discovery via ping sweep,
  kernel neighbour table, ARP scan when root, reverse DNS, DHCP hostnames).
  **Edit a friendly name for any MAC** — shown everywhere
- **Websites** — combined site list with **HTTP (plaintext) and HTTPS (SNI) listed
  separately**, type filter, hit counts, devices, first/last seen
- **Live Packets** — every packet reaching this host: src/dst MAC+IP, protocol,
  ports, length, info
- **Web Traffic** — full HTTP requests **and responses**: headers, bodies, status
  code, TCP-reassembled; **Details** button opens a modal with raw request/response
  content (decoded text or binary preview). TLS items show an explicit
  "Encrypted" badge (no decryption).
- **Section URLs** — every section has its own link: `/overview`, `/users`,
  `/devices`, `/websites`, `/packets`, `/traffic`, `/dns`, `/logins`
- **DNS / Searches** — every domain looked up, keyword-searchable
- **Logins** — cleartext HTTP credentials and secrets from requests **and
  responses**: usernames/passwords (urlencoded, JSON, multipart, Basic auth),
  JWTs (decoded header/claims/expiry/alg=none warnings), Bearer/auth tokens,
  cookies and session cookies (Set-Cookie attributes + missing Secure/HttpOnly/
  SameSite flags), API keys (provider patterns + entropy checks for generic
  keys), tokens in URL query strings (flagged as leaking via logs/referrer) and
  non-login form fields. Every finding is marked **CLEARTEXT** with its exposure
  and flags; repeated captures of the same secret are merged into one row with
  hit count and first/last seen timestamps
- **Filters** — keyword, device, HTTP/HTTPS type, protocol, time window
  (1m/5m/15m/1h/all), row limit, live 2-second refresh, JSON export

## LAN full capture (ARP redirect, ettercap-style)

To capture **other devices' traffic** (DNS queries, HTTPS SNI, HTTP, packets) the
tool uses ARP redirection, like `ettercap`/`arpspoof`:

- When started as root, **LAN full capture is enabled automatically** (set
  `MITM=0` to disable, or toggle the **Enable/Stop LAN full capture** button in
  the sidebar).
- It tells every active LAN device that the gateway IP is at this machine's MAC,
  and tells the gateway that each device IP is at this machine's MAC. IPv4
  forwarding is enabled and an iptables FORWARD accept rule is added while
  active, so traffic keeps flowing through this host unchanged.
- On stop / Ctrl+C / SIGTERM the real gateway MAC is restored on every device
  and on the gateway, the iptables rule is removed, and sysctls are restored.
- All DNS queries (and resolved A/AAAA answers, DNS server, query type) are
  captured in `dns_events`; mDNS/SSDP plumbing noise is ignored.
- This is **capture-only**: no DNS answers are forged, modified or poisoned, and
  HTTPS payloads remain encrypted. Traffic is routed through this machine, not
  decrypted.
- Kernel-forwarded duplicate frames and our own spoofed ARP frames are ignored so
  each packet is counted once and attributed to the correct source MAC.
- Requires root (for raw sockets, forwarding and iptables). Use only on networks
  you own or are explicitly authorized to monitor.

## Performance

- Short TTL read cache for dashboard aggregates (`counts`, `stats`, domains,
  services) so 2-second polling does not rescan tables every request.
- SQLite WAL + indexes on timestamps, source MACs, hosts/SNI/query and packet
  fields.
- Packet writes are batched every 0.5s; mDNS/technical DNS noise is dropped at
  ingestion; repeated visits are collapsed per (domain, device) in the live feed.

## Run

```bash
./run.sh
```

Open the URL it prints (e.g. `http://localhost:5000`; auto-picks the next free port
if busy). Stop any previously running instance first so the new code is used.

Environment flags: `MITM=0` disables automatic LAN full capture; `CAPTURE_ENGINE=scapy`
forces the scapy engine; `PORT=5000` sets the preferred port; `WIFI_DB=/path.db`
uses a different database.

Python deps: `pip install -r requirements.txt` (flask, scapy).
System deps: Wireshark (`tshark`/`dumpcap`), `iptables` (for LAN full capture).

## Important limitations

- Without LAN full capture, a normal WiFi/Ethernet client only receives **your own
  unicast traffic plus broadcast/multicast** (ARP, DHCP, mDNS, ...). Other clients'
  traffic is switched directly to them and never reaches this machine's card;
  enable LAN full capture to redirect it through this host.
- ARP redirection works for IPv4 internet traffic. Devices using IPv6-only paths,
  DoH/DoT, or client-isolated WiFi (AP isolation) may not be fully visible.
- **HTTPS/TLS is end-to-end encrypted.** The dashboard shows the site name via DNS
  and TLS SNI but cannot read HTTPS page contents or HTTPS passwords. This tool
  does not decrypt HTTPS or spoof DNS responses.
- Plaintext HTTP is captured fully, including form logins. Modern sites are mostly
  HTTPS, so HTTP entries only appear for actual HTTP traffic.

## Authorized use only

Use this tool only on networks you own or have explicit permission to monitor
(your home lab, classroom, audit engagement). Sniffing traffic on networks you are
not authorized to monitor may be illegal.
