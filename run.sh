#!/usr/bin/env bash
# WiFi Monitor launcher
set -e
cd "$(dirname "$0")"

# tshark/dumpcap can capture without root if we're in the wireshark group;
# otherwise re-run with sudo so packet capture works.
if [ "$(id -u)" -ne 0 ] && { ! command -v tshark >/dev/null 2>&1 || ! id -nG | grep -qw wireshark; }; then
  echo "Packet capture needs root or wireshark-group permission. Re-running with sudo..."
  exec sudo bash "$0" "$@"
fi

PYTHON="${PYTHON:-python3}"
if ! $PYTHON -c "import flask, scapy" 2>/dev/null; then
  echo "Installing dependencies (flask, scapy)..."
  $PYTHON -m pip install --quiet flask scapy
fi

export PYTHONUNBUFFERED=1
echo "Starting WiFi Monitor... open the dashboard URL printed below (Ctrl+C to stop)"
exec $PYTHON app.py
