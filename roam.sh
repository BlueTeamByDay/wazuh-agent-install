#!/bin/bash
# For a Linux computer with the Wazuh agent: gives the agent a second address for its server,
# which it uses when the first one does not answer. The second address is a relay you set up
# with relay.sh. Safe to run again. Run as root:
#
#   curl -fsSL <raw-url>/roam.sh | sudo bash -s -- ADDRESS    add ADDRESS (what relay.sh printed) as second server
#   curl -fsSL <raw-url>/roam.sh | sudo bash -s -- check      show how the agent is connected; changes nothing
#   curl -fsSL <raw-url>/roam.sh | sudo bash -s -- remove     take the second server out again
#
# What it does: adds one <server> entry (ADDRESS, port 1514, TCP) after the existing one in
# /var/ossec/etc/ossec.conf, between two marker comments, and restarts the agent. The agent
# keeps trying its first server first. The agent's key stays the same. If the agent does not
# start with the change, the earlier configuration is put back.
set -euo pipefail
R="${ROAM_TEST_ROOT:-}"
DIR=$R/var/ossec; CONF=$DIR/etc/ossec.conf; LOG=$DIR/logs/ossec.log; STATE=$DIR/var/run/wazuh-agentd.state
PORT=1514
die() { echo "ERROR: $*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || [ -n "$R" ] || die "run this as root (sudo)"
[ -f "$CONF" ] || die "no Wazuh agent found on this computer ($CONF)"
MODE="${1:-}"
[ -n "$MODE" ] || { sed -n 2,8p "$0" 2>/dev/null || true; die "give the relay's address, 'check' or 'remove'"; }

without_block() { sed '/<!-- siem-roam begin -->/,/<!-- siem-roam end -->/d' "$1"; }
servers() { # stdin: a configuration; prints the server addresses of its first <client> section
  awk '/<client>/ {c=1} c && /<address>/ {s=$0; sub(/.*<address>[ \t]*/, "", s); sub(/[ \t]*<\/address>.*/, "", s); print s} c && /<\/client>/ {exit}'
}
with_block() { # stdin: a configuration without our block; $1: the address
  awk -v a="$1" -v p="$PORT" '
    { l[NR] = $0 }
    /<client>/ && !c { c = 1 }
    c == 1 && /<\/server>/ { at = NR }
    c == 1 && /<\/client>/ { c = 2 }
    END {
      if (!at) exit 3
      for (i = 1; i <= NR; i++) {
        print l[i]
        if (i == at) {
          print "    <!-- siem-roam begin -->"; print "    <server>"; print "      <address>" a "</address>"
          print "      <port>" p "</port>"; print "      <protocol>tcp</protocol>"; print "    </server>"
          print "    <!-- siem-roam end -->"
        }
      }
    }'
}
answers() { timeout 6 bash -c "exec 3<>/dev/tcp/$1/$PORT" 2>/dev/null; }
status() { sed -n "s/^status='\(.*\)'$/\1/p" "$STATE" 2>/dev/null | tail -1; }
connected_through() { # $1: number of log lines to skip; prints the server of the last "Connected" line after them
  tail -n +"$(( $1 + 1 ))" "$LOG" 2>/dev/null | sed -n 's/.*Connected to the server (\[\{0,1\}\([^]):\/]*\).*/\1/p' | tail -1
}
restart_agent() { # $1: the backup to put back if the agent does not start
  systemctl restart wazuh-agent 2>/dev/null || true
  sleep 5
  if systemctl is-active --quiet wazuh-agent; then return 0; fi
  cat "$1" > "$CONF"; systemctl restart wazuh-agent 2>/dev/null || true
  return 1
}

if [ "$MODE" = check ]; then
  OWN=$(without_block "$CONF" | servers)
  for s in $(servers < "$CONF"); do
    kind="second server (added by this script)"; grep -qxF "$s" <<<"$OWN" && kind="server"
    if answers "$s"; then echo "   $kind $s: answers from here"; else echo "   $kind $s: does not answer from here"; fi
  done
  T=$(connected_through 0)
  echo "The agent says: $(status || true)${T:+; it last connected through $T}"
  exit 0
fi

TMP=$(mktemp); trap 'rm -f "$TMP"' EXIT
if [ "$MODE" = remove ]; then
  without_block "$CONF" > "$TMP"
  if cmp -s "$TMP" "$CONF"; then echo "There was no second server to take out. Nothing changed."; exit 0; fi
  cp -p "$CONF" "$CONF.before-roam-remove"; cat "$TMP" > "$CONF"
  if restart_agent "$CONF.before-roam-remove"; then echo "Removed. The agent now only knows: $(servers < "$CONF" | paste -sd' ')"
  else die "the agent did not start with the changed configuration; the earlier one was put back"; fi
  exit 0
fi

[[ "$MODE" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$ ]] || die "give the relay's address (what relay.sh printed), 'check' or 'remove'"
OWN=$(without_block "$CONF" | servers)
[ -n "$OWN" ] || die "the agent configuration has no server entry; this agent is not set up in the usual way"
if grep -qxF "$MODE" <<<"$OWN"; then echo "$MODE is already this agent's own server. Nothing changed."; exit 0; fi
answers "$MODE" || die "this computer cannot reach $MODE:$PORT right now (if the relay listens on Tailscale: is Tailscale connected here?). Nothing was changed."
echo "1. $MODE:$PORT answers from here."

without_block "$CONF" | with_block "$MODE" > "$TMP" || die "the agent configuration has no <server> entry to add a second one to"
SKIP=$(wc -l < "$LOG" 2>/dev/null || echo 0)
if cmp -s "$TMP" "$CONF"; then echo "2. The agent already has this second server."; SKIP=0
else
  cp -p "$CONF" "$CONF.before-roam"; cat "$TMP" > "$CONF"
  restart_agent "$CONF.before-roam" || die "the agent did not start with the changed configuration; the earlier one was put back"
  echo "2. Second server added; the agent knows: $(servers < "$CONF" | paste -sd' '). Agent restarted."
fi
printf '3. Waiting for the agent to connect (up to 5 minutes; it tries the first server first) '
T=""
for _ in $(seq 60); do
  T=$(connected_through "$SKIP")
  if [ "$(status || true)" = connected ] && [ -n "$T" ]; then break; fi
  T=""; printf '.'; sleep "${ROAM_TEST_WAIT:-5}"
done
echo
if [ -n "$T" ]; then echo "OK: the agent is connected to its server through $T."
else echo "The agent is not connected yet (it says: $(status || true)). The second server stays in place. Look again in a few minutes with 'check'; the agent's own messages are in $LOG"; fi
