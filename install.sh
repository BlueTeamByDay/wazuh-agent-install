#!/bin/bash
# Wazuh agent installer for Linux (Debian/Ubuntu and Fedora/RHEL family; x86_64 and arm64).
# Installs one exact agent version, checked by SHA-256, and enrols it with your Wazuh server.
#
#   curl -fsSL <raw-url>/install.sh | sudo bash
#   curl -fsSL <raw-url>/install.sh | sudo bash -s -- <server-address> [agent-name]
#
# It asks for the server address and the agent name (if not given) and the enrolment password.
# Nothing about your network and no secret is stored in this file.
set -euo pipefail

VERSION=4.14.11-1
BASE=https://packages.wazuh.com/4.x
die() { echo "ERROR: $*" >&2; exit 1; }

MANAGER="${1:-}"; NAME="${2:-}"
[ "$(id -u)" = 0 ] || die "run this with sudo"
# An earlier agent install that never enrolled (it has no agent key) is cleared away first.
# An enrolled agent, or anything else in /var/ossec, is left alone.
if command -v dpkg-query >/dev/null 2>&1 && dpkg-query -W -f='${Status}' wazuh-agent 2>/dev/null | grep -v 'not-installed' >/dev/null; then
  [ ! -s /var/ossec/etc/client.keys ] || die "a Wazuh agent is already installed and enrolled here"
  echo "Removing an earlier agent install that never enrolled..."
  systemctl stop wazuh-agent >/dev/null 2>&1 || true
  pkill -f '^/var/ossec/bin/wazuh-' 2>/dev/null || true
  # The package's own removal steps fail when files are missing, so they are skipped
  # and the leftovers are cleared here instead.
  rm -f /var/lib/dpkg/info/wazuh-agent.prerm /var/lib/dpkg/info/wazuh-agent.postrm
  dpkg --purge --force-remove-reinstreq wazuh-agent >/dev/null 2>&1 || die "could not remove the earlier install"
  rm -rf /var/ossec /etc/audit/plugins.d/af_wazuh.conf /etc/audisp/plugins.d/af_wazuh.conf
fi
[ ! -e /var/ossec ] || die "/var/ossec already exists: a Wazuh agent or server is already installed here"
[ -r /dev/tty ] || die "no terminal to ask questions on"
[ -n "$MANAGER" ] || read -r -p "Address of your Wazuh server: " MANAGER </dev/tty
[[ "$MANAGER" =~ ^[A-Za-z0-9.:-]{1,253}$ ]] || die "server address looks wrong: $MANAGER"

case "$(uname -m)" in
  x86_64)        ARCH=x86_64 ;;
  aarch64|arm64) ARCH=aarch64 ;;
  *) die "unsupported CPU: $(uname -m)" ;;
esac
if command -v dpkg >/dev/null 2>&1 && command -v apt-get >/dev/null 2>&1; then KIND=deb
elif command -v rpm >/dev/null 2>&1; then KIND=rpm
else die "neither dpkg nor rpm found"; fi

case "$KIND-$ARCH" in
  deb-x86_64)  URL=$BASE/apt/pool/main/w/wazuh-agent/wazuh-agent_${VERSION}_amd64.deb
               SUM=af1dd6e83350ecdb3e9c26a6467e3cc701766bf5519f63b3f213148dd5e8e89d ;;
  deb-aarch64) URL=$BASE/apt/pool/main/w/wazuh-agent/wazuh-agent_${VERSION}_arm64.deb
               SUM=28a57d4bb7cb0c441f7b8046b8f15afd37819f0d768663326b4367dd8a8e0318 ;;
  rpm-x86_64)  URL=$BASE/yum/wazuh-agent-${VERSION}.x86_64.rpm
               SUM=17362b1e88be0e53704c9c98664c5a92c560ab0abee8e08fcf6c95d6b7f4f316 ;;
  rpm-aarch64) URL=$BASE/yum/wazuh-agent-${VERSION}.aarch64.rpm
               SUM=6e53002ecb212d35d13714c4efe87bf37d2ec1f8725852aad2f59346ded82684 ;;
esac

# --- name: shown in the Wazuh dashboard, so make it one you will recognise ---
DEFAULT_NAME=$(hostname -s 2>/dev/null || hostname)
while :; do
  if [ -z "$NAME" ]; then
    read -r -p "Name for this computer in Wazuh [$DEFAULT_NAME]: " NAME </dev/tty
    NAME="${NAME:-$DEFAULT_NAME}"
  fi
  [[ "$NAME" =~ ^[A-Za-z0-9._-]{2,64}$ ]] && break
  echo "Use 2-64 letters, digits, dot, dash or underscore."; NAME=""
done

read -r -s -p "Wazuh enrolment password: " PW </dev/tty; echo
[ -n "$PW" ] || die "no password given"
[[ "$PW" =~ ^[[:graph:]]+$ ]] || die "the password contains spaces or unprintable characters"

TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
PKG="$TMP/wazuh-agent.$KIND"
echo "Downloading wazuh-agent $VERSION ($KIND, $ARCH)..."
if command -v curl >/dev/null 2>&1; then curl -fsSL -o "$PKG" "$URL"; else wget -q -O "$PKG" "$URL"; fi
echo "$SUM  $PKG" | sha256sum -c --quiet - || die "checksum mismatch: the download is not the reviewed package"
echo "Checksum OK."

# the package needs these three; a minimal system may not have them
if [ "$KIND" = deb ] && ! dpkg -s lsb-release adduser procps >/dev/null 2>&1; then
  apt-get update -qq; DEBIAN_FRONTEND=noninteractive apt-get install -y -qq lsb-release adduser procps >/dev/null
fi
export WAZUH_MANAGER="$MANAGER" WAZUH_AGENT_NAME="$NAME" WAZUH_REGISTRATION_PASSWORD="$PW"
if [ "$KIND" = deb ]; then DEBIAN_FRONTEND=noninteractive dpkg -i "$PKG"; else rpm -i --quiet "$PKG"; fi
unset WAZUH_REGISTRATION_PASSWORD PW

# Keep up to 100000 events while the server cannot be reached. With the defaults the agent
# holds only about 1000 and drops the rest. Both settings are needed.
sed -i '/^logcollector\.queue_size=/d' /var/ossec/etc/local_internal_options.conf
echo 'logcollector.queue_size=100000' >> /var/ossec/etc/local_internal_options.conf
sed -i '/<client_buffer>/,/<\/client_buffer>/s|<queue_size>[0-9]*</queue_size>|<queue_size>100000</queue_size>|' /var/ossec/etc/ossec.conf
grep -q '<queue_size>100000</queue_size>' /var/ossec/etc/ossec.conf || echo "note: could not raise the agent buffer in ossec.conf"

systemctl daemon-reload
systemctl enable --now wazuh-agent

echo "Waiting for the agent to enrol as '$NAME'..."
OK=""
for _ in $(seq 1 20); do
  sleep 3
  if [ -s /var/ossec/etc/client.keys ] && grep -q 'Connected to the server' /var/ossec/logs/ossec.log 2>/dev/null; then OK=1; break; fi
done
if [ -n "$OK" ]; then
  # the enrolment password is only needed once; do not leave it on this machine
  rm -f /var/ossec/etc/authd.pass
  echo "DONE: '$NAME' is enrolled and connected to $MANAGER."
else
  echo "NOT CONNECTED YET. Last agent messages:"
  grep -E 'ERROR|WARN|enroll|Connected|Valid key' /var/ossec/logs/ossec.log 2>/dev/null | tail -8
  echo "Common causes: wrong password, this network is not allowed to reach the server, or the name is already taken."
  exit 1
fi
