# WiFi Monitor — project instructions

## Archify (installed globally)

- Archify 3.4.0 skills: `~/.agents/skills/archify` and `~/.agents/skills/archify-pr`
- Verify: `node ~/.agents/skills/archify/bin/archify.mjs doctor`
- Baseline diagram: `docs/archify/wifi-monitor.architecture.html`
  (source: `.archify/architecture-wifi-monitor-20261226-111200/candidate.json`)
- On any prompt in this directory that changes architecture, capture flow, data flow,
  API endpoints or dashboard behavior, check the Archify diagram and update it so it
  matches the code:
  `node ~/.agents/skills/archify/bin/archify.mjs finalize architecture <candidate.json> docs/archify/wifi-monitor.architecture.html --quality showcase --json`
- Keep the candidate JSON in `.archify/`; do not regenerate unrelated diagrams.

## Project notes

- Run: `./run.sh` (needs sudo for tshark capture, ARP redirect and iptables).
- `MITM=0` disables automatic LAN full capture (ARP redirect).
- `CAPTURE_ENGINE=scapy` forces the scapy fallback engine.
- Use only on networks you own or are explicitly authorized to monitor.
