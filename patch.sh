#!/bin/bash
# Lets your Wazuh server ask this Linux computer to update itself, when the server's owner
# says so. Nothing here runs on a schedule and nothing ever restarts the computer or a service.
#
# Run as root:
#   curl -fsSL <raw-url>/patch.sh | sudo bash
# To take it off again:
#   curl -fsSL <raw-url>/patch.sh | sudo bash -s -- remove
#
# What it installs:
#   /var/ossec/active-response/bin/siem-patch   what the Wazuh agent starts when the server
#                                               sends the command "!siem-patch" with one word
#   /usr/local/sbin/siem-patch-worker           does the work, in its own systemd unit
#
# The one word decides what happens; anything else is refused:
#   check        list packages that are out of date. Changes nothing (it refreshes the package lists).
#   app.<name>   update one package
#   security     update the packages that have a security update
#   apps         update every package (never removes one, never changes a config file you edited)
# Results are written as lines beginning "siem-patch:" to /var/ossec/logs/active-responses.log,
# which the agent already sends to the server.
set -euo pipefail
BIN=/var/ossec/active-response/bin
die() { echo "ERROR: $*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || die "run this as root (sudo)"
[ -d "$BIN" ] || die "no Wazuh agent found on this computer"
command -v systemd-run >/dev/null || die "this needs systemd"
command -v apt-get >/dev/null || command -v dnf >/dev/null || die "neither apt nor dnf found"

if [ "${1:-}" = remove ]; then
  rm -f "$BIN/siem-patch" /usr/local/sbin/siem-patch-worker
  echo "Removed. The Wazuh server can no longer start updates on this computer."
  exit 0
fi

# ---- 1. what the agent starts: hands the request to a systemd unit and returns at once ----
cat > "$BIN/siem-patch" <<'ENTRY'
#!/bin/bash
# Started by the Wazuh agent. Reads the server's message, checks the one word in it and starts
# the worker in its own unit. Prints nothing: the agent waits on this script's output.
exec >/dev/null 2>&1
LOG=/var/ossec/logs/active-responses.log
say() { printf '%s siem-patch: {"kind":"%s","text":"%s"}\n' "$(date '+%Y/%m/%d %H:%M:%S')" "$1" "$2" >> "$LOG"; }
read -r -t 10 msg || true
word=$(printf '%s' "$msg" | sed -n 's/.*"extra_args":\["\([^"]*\)".*/\1/p')
[[ "$word" =~ ^(check|apps|security|app\.[A-Za-z0-9][A-Za-z0-9._+-]{1,80})$ ]] || { say refused "not one of: check, apps, security, app.<name>"; exit 1; }
if systemctl is-active --quiet siem-patch-run.service; then say refused "busy with an earlier request; $word was not started"; exit 1; fi
systemctl reset-failed siem-patch-run.service || true
systemd-run --quiet --collect --unit siem-patch-run /usr/local/sbin/siem-patch-worker "$word" || { say error "could not start the worker"; exit 1; }
say accepted "$word"
ENTRY

# ---- 2. the worker ----
cat > /usr/local/sbin/siem-patch-worker <<'WORKER'
#!/bin/bash
# Does one request and writes what happened to the agent's active-responses.log, one short
# line per fact. Never restarts the computer or a service.
set -uo pipefail
ACTION="${1:-}"
LOG="${SIEM_PATCH_TEST:-/var/ossec/logs/active-responses.log}"
RUN=$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')
export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l LC_ALL=C
APT=(apt-get -y -q -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold)

# say KIND key=text key:=raw ...   ("key:=" for numbers and true/false)
say() { local kind=$1 out k v; shift
  out="{\"run\":\"$RUN\",\"action\":\"$ACTION\",\"kind\":\"$kind\""
  for kv in "$@"; do
    if [[ "$kv" == *:=* ]]; then out+=",\"${kv%%:=*}\":${kv#*:=}"
    else k=${kv%%=*}; v=${kv#*=}; v=${v//\\/\\\\}; v=${v//\"/\\\"}; v=$(printf '%s' "$v" | tr -d '\000-\037' | cut -c1-300); out+=",\"$k\":\"$v\""; fi
  done
  printf '%s siem-patch: %s}\n' "$(date '+%Y/%m/%d %H:%M:%S')" "$out" >> "$LOG"; }
tail3() { grep -v '^[[:space:]]*$' | tail -3 | tr '\n' '|' | tr -s ' '; }
restart_needed() { [ -e /var/run/reboot-required ] && echo true && return
  if command -v needs-restarting >/dev/null; then needs-restarting -r >/dev/null 2>&1 && echo false || echo true; return; fi; echo false; }

# ---------- Debian, Ubuntu ----------
apt_list() { # prints: name<TAB>have<TAB>want<TAB>security(true|false)
  local re='^([^/]+)/([^ ]+) ([^ ]+) [^ ]+ \[upgradable from: ([^]]+)\]$'
  apt list --upgradable 2>/dev/null | while read -r line; do
    [[ "$line" =~ $re ]] || continue
    sec=false; [[ "${BASH_REMATCH[2]}" == *-security* ]] && sec=true
    printf '%s\t%s\t%s\t%s\n' "${BASH_REMATCH[1]}" "${BASH_REMATCH[4]}" "${BASH_REMATCH[3]}" "$sec"
  done; }
do_apt() {
  apt-get update -qq >/dev/null 2>&1 || say note text="the package lists could not be refreshed; the list below may be old"
  local before after n=0 nsec rc out pkgs
  before=$(apt_list); nsec=$(printf '%s\n' "$before" | grep -c $'\ttrue$' || true)
  [ -n "$before" ] && n=$(printf '%s\n' "$before" | wc -l)
  case "$ACTION" in
  check)
    printf '%s\n' "$before" | head -150 | while IFS=$'\t' read -r name have want sec; do
      [ -n "$name" ] && say program name="$name" have="$have" want="$want" security:="$sec"; done
    say programs ok:=true outdated:="$n" security:="$nsec"; return ;;
  apps)     out=$("${APT[@]}" upgrade --with-new-pkgs 2>&1); rc=$? ;;
  security) pkgs=$(printf '%s\n' "$before" | awk -F'\t' '$4=="true"{print $1}')
            if [ -z "$pkgs" ]; then say programs ok:=true outdated_before:="$n" outdated_after:="$n" text="no security updates are waiting"; return; fi
            # shellcheck disable=SC2086
            out=$("${APT[@]}" install --only-upgrade $pkgs 2>&1); rc=$? ;;
  app.*)    pkgs=${ACTION#app.}
            st=$(dpkg-query -W -f='${Status}' "$pkgs" 2>/dev/null || true)
            [[ "$st" == *"install ok installed"* ]] || { say programs ok:=false text="$pkgs is not installed on this computer"; return 1; }
            out=$("${APT[@]}" install --only-upgrade "$pkgs" 2>&1); rc=$? ;;
  esac
  after=$(apt_list); local m=0; [ -n "$after" ] && m=$(printf '%s\n' "$after" | wc -l)
  printf '%s\n' "$before" | head -150 | while IFS=$'\t' read -r name have want sec; do
    [ -n "$name" ] || continue
    [[ "$ACTION" == app.* && "$name" != "${ACTION#app.}" ]] && continue
    [[ "$ACTION" == security && "$sec" != true ]] && continue
    if grep -q "^$name"$'\t' <<< "$after"; then say program name="$name" have="$have" want="$want" updated:=false
    else say program name="$name" have="$have" want="$want" updated:=true; fi
  done
  [ "$rc" = 0 ] && ok=true || ok=false
  say programs ok:="$ok" exit:="$rc" outdated_before:="$n" outdated_after:="$m" text="$(printf '%s\n' "$out" | tail3)"
  if command -v needrestart >/dev/null; then
    svc=$(needrestart -b -r l 2>/dev/null | sed -n 's/^NEEDRESTART-SVC: //p' | head -15 | tr '\n' ' ')
    [ -n "$svc" ] && say note text="services still running the old version (not restarted): $svc"
  fi
  [ "$rc" = 0 ]; }

# ---------- Fedora, RHEL family ----------
do_dnf() {
  local before n rc out
  before=$(dnf -q check-update 2>/dev/null | awk 'NF==3 && $1 ~ /\./ {print $1 "\t" $2}')
  n=0; [ -n "$before" ] && n=$(printf '%s\n' "$before" | wc -l)
  case "$ACTION" in
  check)
    printf '%s\n' "$before" | head -150 | while IFS=$'\t' read -r name want; do [ -n "$name" ] && say program name="$name" want="$want"; done
    say programs ok:=true outdated:="$n"; return ;;
  apps)     out=$(dnf -y -q upgrade 2>&1); rc=$? ;;
  security) out=$(dnf -y -q upgrade --security 2>&1); rc=$? ;;
  app.*)    out=$(dnf -y -q upgrade "${ACTION#app.}" 2>&1); rc=$? ;;
  esac
  local m; m=$(dnf -q check-update 2>/dev/null | awk 'NF==3 && $1 ~ /\./' | wc -l)
  [ "$rc" = 0 ] && ok=true || ok=false
  say programs ok:="$ok" exit:="$rc" outdated_before:="$n" outdated_after:="$m" text="$(printf '%s\n' "$out" | tail3)"
  [ "$rc" = 0 ]; }

if ! [[ "$ACTION" =~ ^(check|apps|security|app\.[A-Za-z0-9][A-Za-z0-9._+-]{1,80})$ ]]; then
  ACTION=refused; say done ok:=false text="not a known request"; exit 1; fi
say start computer="$(hostname)" as="$(id -un)"
if command -v apt-get >/dev/null; then do_apt; rc=$?
elif command -v dnf >/dev/null; then do_dnf; rc=$?
else say programs ok:=false text="neither apt nor dnf found"; rc=1; fi
[ "$rc" = 0 ] && ok=true || ok=false
say done ok:="$ok" restart_needed:="$(restart_needed)"
WORKER

chown root:wazuh "$BIN/siem-patch" 2>/dev/null || chown root:root "$BIN/siem-patch"
chmod 750 "$BIN/siem-patch"; chown root:root /usr/local/sbin/siem-patch-worker; chmod 755 /usr/local/sbin/siem-patch-worker
echo 'Installed. Trying it out with "check" (lists what is out of date, changes nothing).'

# ---- 3. try it: the same path the server uses, minus the agent ----
LOG=/var/ossec/logs/active-responses.log; touch "$LOG"; from=$(wc -l < "$LOG")
printf '%s\n' '{"version":1,"command":"add","parameters":{"extra_args":["check"],"alert":{}}}' | "$BIN/siem-patch" || true
for _ in $(seq 100); do sleep 3; new=$(tail -n +"$((from + 1))" "$LOG"); [[ "$new" == *'"kind":"done"'* ]] && break; done
new=$(tail -n +"$((from + 1))" "$LOG" | grep 'siem-patch: ' || true)
printf '%s\n' "$new" | sed -n 1,8p; total=$(printf '%s\n' "$new" | wc -l); [ "$total" -gt 8 ] && { echo "   ... ($((total - 10)) more lines) ..."; printf '%s\n' "$new" | tail -2; }
if [[ "$new" == *'"kind":"done","ok":true'* ]]; then echo "OK: this computer can now be updated from the Wazuh server."
else echo "The trial run did not finish cleanly. Send the lines above to whoever set this up."; fi
