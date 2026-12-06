#!/bin/bash
# Run on a VPS as root. It sets up one WireGuard tunnel endpoint so that a Wazuh server
# sitting behind a home router can dial OUT to this VPS. No port is opened at home; this
# VPS listens on one UDP port, and only the server's key can use it.
#
#   curl -fsSL <raw-url>/vps-tunnel.sh | sudo bash -s -- <number 1-50> <server-public-key>
#
# Through the tunnel this VPS can reach the server's Wazuh agent ports and nothing else
# (the server enforces that). Safe to run again: it keeps the same key.
set -euo pipefail
die() { echo "ERROR: $*" >&2; exit 1; }
N="${1:-}"; SPUB="${2:-}"
[ "$(id -u)" = 0 ] || die "run this with sudo"
[[ "$N" =~ ^[0-9]+$ ]] && [ "$N" -ge 1 ] && [ "$N" -le 50 ] || die "first argument: this VPS's number, 1 to 50"
[[ "$SPUB" =~ ^[A-Za-z0-9+/]{43}=$ ]] || die "second argument: the server's WireGuard public key"
IF=wg-siem; CONF=/etc/wireguard/$IF.conf; PORT=51820; NET=10.99.0; ME=$NET.$((10 + N))

if ! command -v wg-quick >/dev/null; then
  echo "installing WireGuard tools"
  if command -v apt-get >/dev/null; then apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq wireguard-tools
  elif command -v dnf >/dev/null; then dnf -y -q install wireguard-tools
  else die "install wireguard-tools by hand, then run this again"; fi
fi
ip link add dev wgtest0 type wireguard 2>/dev/null && ip link del wgtest0 || die "this VPS's kernel has no WireGuard (container-type VPS?)"

umask 077; mkdir -p /etc/wireguard
KEY=$(sed -n 's/^PrivateKey = //p' "$CONF" 2>/dev/null || true); [ -n "$KEY" ] || KEY=$(wg genkey)
# A VPN on this VPS that takes all traffic (wg-quick style: "not fwmark X lookup TABLE") would
# also swallow this tunnel's own replies. Giving this tunnel the same mark keeps its packets on
# the normal route, the way that VPN does for its own. Incoming tunnel packets get the mark too,
# so that a strict reverse-path filter does not throw them away.
# Take an earlier version of this tunnel down with the settings it was started with.
systemctl stop "wg-quick@$IF" 2>/dev/null || true; ip link del "$IF" 2>/dev/null || true
MARK=$(ip -4 rule show | sed -n 's/.*not from all fwmark \(0x[0-9a-f]*\) lookup.*/\1/p' | sed -n 1p)
UPLINK=$(ip -4 route show default table main | awk '{for (i = 1; i < NF; i++) if ($i == "dev") print $(i + 1)}' | sed -n 1p)
{
  printf '[Interface]\nPrivateKey = %s\nAddress = %s/32\nListenPort = %s\n' "$KEY" "$ME" "$PORT"
  if [ -n "$MARK" ]; then
    printf 'FwMark = %s\n' "$MARK"
    if [ -n "$UPLINK" ] && command -v nft >/dev/null; then
      printf "PostUp = nft 'add table inet wgsiem; flush table inet wgsiem; add chain inet wgsiem pre { type filter hook prerouting priority -140; }; add rule inet wgsiem pre iifname \"%s\" udp dport %s meta mark set %s'\n" "$UPLINK" "$PORT" "$MARK"
      printf 'PreDown = nft delete table inet wgsiem 2>/dev/null || true\n'
    fi
  fi
  printf '\n[Peer]\n# the Wazuh server\nPublicKey = %s\nAllowedIPs = %s.1/32\n' "$SPUB" "$NET"
} > "$CONF"
[ -z "$MARK" ] || echo "A full-tunnel VPN is active here (mark $MARK): this tunnel's own packets are kept off it."
PUB=$(printf '%s' "$KEY" | wg pubkey); unset KEY
systemctl enable -q "wg-quick@$IF"; systemctl restart "wg-quick@$IF"

if command -v ufw >/dev/null && ufw status 2>/dev/null | grep '^Status: active' >/dev/null; then ufw allow "$PORT/udp" >/dev/null && echo "ufw: opened UDP $PORT"; fi
if command -v firewall-cmd >/dev/null && firewall-cmd --state >/dev/null 2>&1; then firewall-cmd -q --permanent --add-port="$PORT/udp" && firewall-cmd -q --reload && echo "firewalld: opened UDP $PORT"; fi

if command -v nft >/dev/null && nft list ruleset 2>/dev/null | grep -E 'hook output .*policy drop' >/dev/null; then
  echo "NOTE: this VPS has a firewall that blocks outgoing traffic by default (a VPN kill switch?)."
  echo "      The agent will only get through if that firewall allows traffic leaving through $IF."
fi
ADDR=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "src") print $(i + 1)}')
echo
echo "Tunnel endpoint is up: $IF, address $ME, UDP port $PORT."
echo "If your VPS provider has its own firewall (security group), allow inbound UDP $PORT there too."
case "$ADDR" in 10.*|192.168.*|172.1[6-9].*|172.2?.*|172.3[01].*|100.6[4-9].*|100.[7-9]?.*|100.1[01]?.*|100.12[0-7].*|"")
  echo "This VPS only shows a private address (${ADDR:-none}); use its PUBLIC address in the line below."; ADDR="<PUBLIC-ADDRESS>" ;;
esac
echo
echo "Now run this on the Wazuh server:"
echo "  sudo siem-vps add $N $PUB $ADDR"
