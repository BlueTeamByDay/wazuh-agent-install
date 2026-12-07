#!/bin/bash
# For a Wazuh server at home that dials out to this VPS (see vps-tunnel.sh): lets agents that
# are away from home (laptops) reach the server THROUGH this VPS. Run on the VPS as root:
#
#   curl -fsSL <raw-url>/relay.sh | sudo bash                    listen on this VPS's Tailscale address
#   curl -fsSL <raw-url>/relay.sh | sudo bash -s -- public       listen on every address (open to the internet)
#   curl -fsSL <raw-url>/relay.sh | sudo bash -s -- 203.0.113.7  listen on one address of this VPS
#   curl -fsSL <raw-url>/relay.sh | sudo bash -s -- remove       take it off again
#
# What it does: TCP connections arriving here on port 1514 are passed on, unchanged, to the
# Wazuh server at the far end of the tunnel (10.99.0.1:1514). Nothing is decrypted here; an
# agent still needs its own key to be accepted by the server. No routing or NAT is switched
# on: the passing-on is done by systemd's own small proxy, running without any rights.
#
# Listening only on Tailscale means that only your own devices can reach the port at all.
# "public" exposes the Wazuh server's agent port to the whole internet through this VPS.
set -euo pipefail
PORT=1514; HOME_ADDR=10.99.0.1; IF=wg-siem
U=/etc/systemd/system
die() { echo "ERROR: $*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || die "run this as root (sudo)"

if [ "${1:-}" = remove ]; then
  systemctl disable -q --now siem-relay.socket 2>/dev/null || true
  systemctl stop siem-relay.service 2>/dev/null || true
  rm -f "$U/siem-relay.socket" "$U/siem-relay.service"; systemctl daemon-reload
  if command -v ufw >/dev/null; then
    ufw delete allow in on tailscale0 to any port "$PORT" proto tcp >/dev/null 2>&1 || true
    ufw delete allow "$PORT/tcp" >/dev/null 2>&1 || true
  fi
  echo "Removed. This VPS no longer passes agent traffic on."
  exit 0
fi

PROXY=""
for p in /usr/lib/systemd/systemd-socket-proxyd /lib/systemd/systemd-socket-proxyd; do [ -x "$p" ] && PROXY=$p && break; done
[ -n "$PROXY" ] || die "this system has no systemd-socket-proxyd"
ip link show "$IF" >/dev/null 2>&1 || die "the tunnel to the Wazuh server ($IF) is not set up on this VPS; run vps-tunnel.sh first"
timeout 6 bash -c "exec 3<>/dev/tcp/$HOME_ADDR/$PORT" 2>/dev/null || die "the Wazuh server does not answer through the tunnel ($HOME_ADDR:$PORT). Is the tunnel up?  wg show $IF"

MODE="${1:-tailscale}"; UFW_IF=""
case "$MODE" in
  tailscale)
    command -v tailscale >/dev/null || die "Tailscale is not installed here. Install it, or give 'public' or an address."
    LISTEN=$(tailscale ip -4 2>/dev/null | sed -n 1p)
    [[ "$LISTEN" =~ ^100\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "Tailscale is installed but not connected (no address)"
    UFW_IF=tailscale0 ;;
  public) LISTEN=0.0.0.0 ;;
  *) [[ "$MODE" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || die "give nothing (Tailscale), 'public', an IPv4 address of this VPS, or 'remove'"
     ip -4 -o addr show | grep -F " $MODE/" >/dev/null || die "$MODE is not an address of this VPS"
     LISTEN=$MODE ;;
esac

systemctl stop siem-relay.socket siem-relay.service 2>/dev/null || true
cat > "$U/siem-relay.socket" <<EOF
[Unit]
Description=Wazuh agents away from home: listen ($LISTEN:$PORT)
[Socket]
ListenStream=$LISTEN:$PORT
FreeBind=true
[Install]
WantedBy=sockets.target
EOF
cat > "$U/siem-relay.service" <<EOF
[Unit]
Description=Wazuh agents away from home: pass on to the server through the tunnel
Requires=siem-relay.socket
After=siem-relay.socket
[Service]
ExecStart=$PROXY --connections-max=64 $HOME_ADDR:$PORT
DynamicUser=yes
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
EOF
systemctl daemon-reload
if ! systemctl enable -q --now siem-relay.socket 2>/dev/null; then
  echo "ERROR: this VPS refused to listen on $LISTEN:$PORT. What systemd says:" >&2
  journalctl -u siem-relay.socket -n 4 --no-pager -o cat 2>/dev/null | sed 's/^/   /' >&2
  if [ "$(getenforce 2>/dev/null || true)" = Enforcing ]; then
    echo "   SELinux is enforcing here; its standard rules do not let systemd's proxy listen on port $PORT." >&2
  fi
  systemctl disable -q siem-relay.socket 2>/dev/null || true
  rm -f "$U/siem-relay.socket" "$U/siem-relay.service"; systemctl daemon-reload
  echo "Nothing was left behind." >&2
  exit 1
fi

if command -v ufw >/dev/null && ufw status 2>/dev/null | grep '^Status: active' >/dev/null; then
  if [ -n "$UFW_IF" ]; then ufw allow in on "$UFW_IF" to any port "$PORT" proto tcp >/dev/null && echo "ufw: port $PORT opened on $UFW_IF only"
  else ufw allow "$PORT/tcp" >/dev/null && echo "ufw: port $PORT opened"; fi
fi
if command -v firewall-cmd >/dev/null && firewall-cmd --state >/dev/null 2>&1; then
  echo "NOTE: firewalld is active here; allow TCP $PORT from where your agents come from."
fi

# try it: a connection to the listening address must reach the server
T=$LISTEN; [ "$T" = 0.0.0.0 ] && T=127.0.0.1
if timeout 8 bash -c "exec 3<>/dev/tcp/$T/$PORT" 2>/dev/null; then
  sleep 1
  if systemctl is-active --quiet siem-relay.service; then echo "OK: connections to $LISTEN:$PORT are passed on to the Wazuh server."
  else echo "The port answers, but the passing-on service is not running. Look at: journalctl -u siem-relay.service -n 20"; exit 1; fi
else
  echo "The port does not answer. Look at: systemctl status siem-relay.socket"; exit 1
fi
if [ "$LISTEN" = 0.0.0.0 ]; then
  echo "Give your agents this VPS's public address as a second server. If your provider has its own firewall, allow TCP $PORT there."
else
  echo "Give your agents this address as a second server: $LISTEN"
fi
