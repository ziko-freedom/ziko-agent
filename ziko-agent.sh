#!/bin/bash
# ziko-agent -- the ONLY command the ziko-watchdog central server may run
# on this server (authorized_keys: command="/usr/local/sbin/ziko-agent",restrict).
#   ziko-agent version             -> agent/installed version
#   ziko-agent install V SHA256    -> stdin = release tarball, verified + installed
#   anything else                  -> ziko-watchdog remote (its own whitelist)
# The GitHub token never comes here: the central downloads and verifies the
# release and streams it over SSH (v2.2.0-dev.3).
AGENT_VERSION=3
set -f
umask 077
OPT="${ZIKO_AGENT_OPT:-/opt/ziko-watchdog}"
ZW="${ZIKO_AGENT_ZW:-/usr/local/bin/ziko-watchdog}"
STATE="${ZIKO_AGENT_STATE:-/var/lib/ziko-agent}"
MAX=67108864
die() { echo "ziko-agent: $1" >&2; exit "${2:-1}"; }
installed() { if [ -x "$ZW" ]; then "$ZW" --version 2>/dev/null | sed -n 's/^ziko-watchdog //p' | head -1; else echo none; fi; }
machine() { [ -r /etc/machine-id ] && tr -d '\n' < /etc/machine-id | sha256sum | cut -c1-16 || echo unknown; }
hostfp() { ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub 2>/dev/null | cut -d' ' -f2; }
# v3 (2.2.0-dev.7): free space where releases are installed, for the central's eligibility check
diskkb() { d="$OPT"; [ -d "$d" ] || d=/; df -Pk "$d" 2>/dev/null | awk 'NR==2 {print $4}' | grep -E '^[0-9]+$' || echo unknown; }
vline() { echo "agent=$AGENT_VERSION installed=$(installed) machine=$(machine) disk_kb=$(diskkb)"; }
AK="${ZIKO_AGENT_AK:-/root/.ssh/authorized_keys}"
oneline() { case "$1" in *$'\n'*|*$'\r'*) return 1 ;; esac; return 0; }

do_install() {
  v="$1"; sha="$2"
  printf '%s' "$v" | grep -qE '^[0-9]+\.[0-9]+\.[0-9]+(-(dev|alpha|beta|rc)\.[0-9]+)?$' || die "bad version" 2
  printf '%s' "$sha" | grep -qE '^[0-9a-f]{64}$' || die "bad sha256" 2
  mkdir -p "$STATE" && chmod 700 "$STATE" || die "cannot create $STATE" 2
  exec 9>"$STATE/install.lock"
  flock -n 9 || die "another install is running on this server" 7
  w=$(mktemp -d "$STATE/in.XXXXXX") || die "mktemp failed" 2
  trap 'rm -rf "$w"' EXIT
  head -c "$MAX" > "$w/kit.tgz"
  need=$(( $(stat -c %s "$w/kit.tgz") * 6 / 1024 + 51200 ))
  for d in "$STATE" "$OPT"; do
    [ -d "$d" ] || continue
    avail=$(df -Pk "$d" | awk 'NR==2 {print $4}')
    [ "${avail:-0}" -ge "$need" ] || die "not enough disk space on $d (${avail}KB free, need ${need}KB)" 8
  done
  got=$(sha256sum "$w/kit.tgz" | cut -d' ' -f1)
  [ "$got" = "$sha" ] || die "sha256 mismatch" 3
  python3 - "$w/kit.tgz" <<'PY' || die "unsafe or broken archive" 3
import os, sys, tarfile
with tarfile.open(sys.argv[1]) as t:
    for m in t.getmembers():
        p = os.path.normpath(m.name)
        bad_link = m.issym() and os.path.normpath(os.path.join(os.path.dirname(p), m.linkname)).startswith(("/", ".."))
        if p.startswith(("/", "..")) or m.isdev() or m.islnk() or bad_link:
            sys.exit(1)
PY
  tar xzf "$w/kit.tgz" -C "$w" --no-same-owner || die "extract failed" 3
  kit="$w/ziko-watchdog-v$v"
  [ "$(cat "$kit/VERSION" 2>/dev/null)" = "$v" ] || die "VERSION in archive is not $v" 3
  [ "$(id -u)" = 0 ] || die "needs root" 2
  prev=$(installed); [ -n "$prev" ] || prev=none
  if ! (cd "$kit" && ZIKO_NONINTERACTIVE=1 bash roles/cli.sh install) > "$w/install.log" 2>&1; then
    tail -n 5 "$w/install.log" >&2
    die "installer failed, previous version kept ($prev)" 5
  fi
  if ! "$ZW" --version 2>/dev/null | grep -qF "$v"; then
    if [ "$prev" != none ] && [ "$prev" != "$v" ]; then
      (cd "$kit" && bash roles/cli.sh rollback --to "$prev") > /dev/null 2>&1
    fi
    die "self-test failed, rolled back to $prev" 6
  fi
  if [ -f "$STATE/join" ]; then
    { read -r pub; read -r name; read -r known; } < "$STATE/join"
    "$ZW" fleet authorize "$pub" --known "$known" --name "$name" > /dev/null 2>&1 || true
  fi
  echo "OK $prev -> $v"
}

authorize() {
  # root, or a test run against a private copy (ZIKO_AGENT_AK set)
  [ "$(id -u)" = 0 ] || [ -n "${ZIKO_AGENT_AK:-}" ] || die "run with sudo"
  pub="$1"; name="$2"; known="$3"
  # 2.2.0-dev.7 fix: printf '' | grep fails (no input line), so an EMPTY known list was
  # rejected; and grep -q accepted multi-line input if ANY line matched. Inputs must be
  # one line; an empty known list is valid (a fleet with no other known servers).
  oneline "$pub" && printf '%s' "$pub" | grep -qE '^ssh-ed25519 [A-Za-z0-9+/=]{40,}( [A-Za-z0-9@._:-]{1,64})?$' || die "bad public key"
  oneline "$name" && printf '%s' "$name" | grep -qE '^[A-Za-z0-9][A-Za-z0-9 ._-]{0,39}$' || die "bad server name"
  oneline "$known" && { [ -z "$known" ] || printf '%s' "$known" | grep -qE '^[A-Za-z0-9 ._=:,-]+$'; } || die "bad known-server list"
  self=$(readlink -f "$0")
  [ -x "$self" ] || die "agent $self is not executable"
  body=$(printf '%s' "$pub" | cut -d' ' -f2)
  akd=$(dirname "$AK")
  mkdir -p "$akd" && chmod 700 "$akd"
  touch "$AK"
  # v3: back up first; only lines carrying THIS key are replaced, every other key is kept
  bak="$AK.ziko-bak.$(date +%Y%m%d-%H%M%S)"
  cp -p "$AK" "$bak" && chmod 600 "$bak" || die "cannot back up $AK -- nothing changed"
  total=$(grep -c . "$AK" || true)
  same=$(grep -cF "$body" "$AK" || true)
  t=$(mktemp "$akd/.ziko-ak.XXXXXX") || die "mktemp failed"
  grep -vF "$body" "$AK" > "$t" || true
  printf 'command="%s",restrict %s\n' "$self" "$pub" >> "$t"
  chmod 600 "$t" && mv -f "$t" "$AK" || die "cannot write $AK (backup: $bak)"
  grep -qxF "command=\"$self\",restrict $pub" "$AK" || die "verification failed: forced command missing in $AK (backup: $bak)"
  [ "$(grep -c . "$AK" || true)" -eq "$(( total - same + 1 ))" ] || die "verification failed: key count (backup: $bak)"
  mkdir -p "$STATE" && chmod 700 "$STATE"
  printf '%s\n%s\n%s\n' "$pub" "$name" "$known" > "$STATE/join"
  [ -n "${ZIKO_AGENT_AK:-}" ] || ! sshd -T 2>/dev/null | grep -qx 'permitrootlogin no' || echo "WARNING: PermitRootLogin no -- central cannot connect"
  echo "OK: $name authorized, ziko-watchdog $(installed), no GitHub token needed"
  echo "BACKUP: $bak"
  echo "KEYS: kept $(( total - same )) other line(s), replaced $same old line(s) of the central key"
  echo "AGENT: v$AGENT_VERSION $self MACHINE: $(machine | cut -c1-8)"
  echo "HOST KEY FINGERPRINT of this server: $(hostfp)"
  echo "next on aws arman: sudo ziko-watchdog fleet verify '$name'"
}

if [ -n "${SSH_ORIGINAL_COMMAND:-}" ]; then
  set -- $SSH_ORIGINAL_COMMAND
  if [ "${1:-}" = "ziko-agent" ]; then
    case "${2:-}" in
      version) vline; exit 0 ;;
      install) do_install "${3:-}" "${4:-}"; exit $? ;;
      *) die "refused" 2 ;;
    esac
  fi
  [ -x "$ZW" ] || die "ziko-watchdog not installed yet" 4
  exec "$ZW" remote
fi
case "${1:-}" in
  authorize) shift; authorize "$@" ;;
  version) vline ;;
  *) echo "usage: sudo ziko-agent authorize '<central pubkey>' '<name>' '<name=ip,...>'"; exit 2 ;;
esac
