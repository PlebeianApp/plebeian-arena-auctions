#!/usr/bin/env bash
#
# fips-acl-privilege-setup.sh — give the validator's service user write access
# to /etc/fips/peers.allow, and to NOTHING ELSE under /etc/fips.
#
# WHY THE STICKY BIT, NOT A GROUP-WRITABLE FILE (docs/FIPS.md §"Validator-driven
# admission", 2026-12-07). The validator writes the ACL ATOMICALLY: it creates a
# temp file in the SAME DIRECTORY and renames it over the ACL, so it needs WRITE
# ON THE DIRECTORY, not write on the file. A group-writable `0660` file inside a
# `0755 root:root` directory fails with EACCES on `os.CreateTemp` and every
# admission dies. Plain directory write would be a widening, not a convenience:
# a compromised validator could replace `fips.yaml` (`allow_all: true`) or
# `fips.key` (impersonation — every ACL entry written for the old npub silently
# stops matching). The sticky bit is what keeps that out: in a `+t` directory a
# user may only replace or remove entries it OWNS, so the validator can replace
# its own ACL and nothing else.
#
# WHAT IT DOES
#   1. creates the fipsmesh group if missing and adds the service user to it
#   2. chown root:fipsmesh /etc/fips ; chmod 1770 /etc/fips   (sticky + group write)
#   3. chown <user>:fipsmesh /etc/fips/peers.allow ; chmod 0640
#   4. installs scripts/fips-allow-peer as /usr/local/sbin/fips-allow-peer (0755)
#   5. installs scripts/sudoers.d/arena-fips as /etc/sudoers.d/arena-fips (0440),
#      after checking it with `visudo -cf`
#
# It does NOT touch fips.yaml, fips.key, fips.pub, fips.nft or fips.d/ — those
# stay root-only, and so does the ACL MODE (allow_all / default_decision /
# enforcement_active).
#
# WHAT THE HELPER IS, AND WHY INSTALLING IT IS A DECISION. Step 4 puts a program
# on this host that the validator runs AS ROOT (`sudo -n`, pinned by the sudoers
# fragment to three exact argument shapes). It is single-purpose — one npub
# appended to one ACL file plus one port-scoped drop-in per peer — but it is
# still a root program, and a *compromised* validator can call it with any npub
# and port, because a sudoers rule is command-granular, not value-granular
# (chain/fipspreadmit.go:58-64). Read scripts/fips-allow-peer before applying.
#
# DRY RUN BY DEFAULT. --apply does it.
#
# usage: sudo scripts/fips-acl-privilege-setup.sh [--user arena] [--group fipsmesh] [--apply]

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HELPER_SRC="$HERE/fips-allow-peer"
SUDOERS_SRC="$HERE/sudoers.d/arena-fips"

USER_NAME="arena"
GROUP_NAME="fipsmesh"
APPLY=0
FIPS_DIR="/etc/fips"
ACL="$FIPS_DIR/peers.allow"

die() {
  printf 'fips-acl-privilege-setup: %s\n' "$1" >&2
  exit 1
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --user) USER_NAME="${2:?--user needs a value}"; shift 2 ;;
    --group) GROUP_NAME="${2:?--group needs a value}"; shift 2 ;;
    --apply) APPLY=1; shift ;;
    --dry-run) APPLY=0; shift ;;
    --help | -h)
      sed -n '2,40p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *) die "unknown argument $1" ;;
  esac
done

[ "$(id -u)" -eq 0 ] || die "must run as root (it changes ownership under /etc/fips and installs a sudoers fragment)"
[ -f "$HELPER_SRC" ] || die "$HELPER_SRC is missing — run this from the repo's scripts/ directory"
[ -f "$SUDOERS_SRC" ] || die "$SUDOERS_SRC is missing — run this from the repo's scripts/ directory"
[ -d "$FIPS_DIR" ] || die "$FIPS_DIR does not exist: install FIPS first (PRIMARY-VALIDATOR-SETUP-GUIDE.md §3)"
getent passwd "$USER_NAME" >/dev/null || die "no such service user: $USER_NAME (pass --user <the user in the arena-node@.service unit>)"

do_run() {
  printf '  + %s\n' "$*"
  if [ "$APPLY" -eq 1 ]; then "$@"; fi
}

printf 'fips-acl-privilege-setup: user=%s group=%s dir=%s (%s)\n' \
  "$USER_NAME" "$GROUP_NAME" "$FIPS_DIR" "$([ "$APPLY" -eq 1 ] && echo applying || echo 'DRY RUN')"

# 1. the group, and the service user in it.
if getent group "$GROUP_NAME" >/dev/null; then
  printf '  = group %s exists\n' "$GROUP_NAME"
else
  do_run groupadd --system "$GROUP_NAME"
fi
if id -nG "$USER_NAME" | tr ' ' '\n' | grep -qx "$GROUP_NAME"; then
  printf '  = %s is already in %s\n' "$USER_NAME" "$GROUP_NAME"
else
  do_run usermod -aG "$GROUP_NAME" "$USER_NAME"
fi

# 2. the directory: group-writable AND sticky.
do_run chown root:"$GROUP_NAME" "$FIPS_DIR"
do_run chmod 1770 "$FIPS_DIR"

# 3. the ACL file: owned by the service user. Mode 0640 is enough — the write is
#    atomic via the directory, so the file itself needs no group write — and it
#    keeps the file readable by the FIPS daemon (root) and by fipsmesh.
if [ -e "$ACL" ]; then
  do_run chown "$USER_NAME":"$GROUP_NAME" "$ACL"
  do_run chmod 0640 "$ACL"
else
  printf '  ! %s does not exist yet (arena bootstrap creates it empty); it will be created on first use\n' "$ACL"
fi

# 4. the helper.
do_run install -m 0755 "$HELPER_SRC" /usr/local/sbin/fips-allow-peer

# 5. the sudoers fragment, naming the service user this run was given.
TMP_SUDOERS="$(mktemp)"
trap 'rm -f "$TMP_SUDOERS"' EXIT
sed "s/^arena ALL=/$(printf '%s' "$USER_NAME" | sed 's/[&/\\]/\\&/g') ALL=/" "$SUDOERS_SRC" >"$TMP_SUDOERS"
if ! visudo -cf "$TMP_SUDOERS" >/dev/null; then
  visudo -cf "$TMP_SUDOERS" || true
  die "the sudoers fragment did not parse; nothing was installed"
fi
do_run install -m 0440 "$TMP_SUDOERS" /etc/sudoers.d/arena-fips
printf '  = sudoers fragment parsed OK (%s)\n' "$(grep -c 'NOPASSWD' "$TMP_SUDOERS") NOPASSWD rule(s)"

printf '\nfips-acl-privilege-setup: done (%s)\n' "$([ "$APPLY" -eq 1 ] && echo applied || echo 'nothing changed — re-run with --apply')"
if [ "$APPLY" -eq 1 ]; then
  printf 'Verify:\n'
  printf '  ls -ld %s              # expect drwxrwx--T  root %s\n' "$FIPS_DIR" "$GROUP_NAME"
  printf '  ls -l  %s       # expect %s:%s\n' "$ACL" "$USER_NAME" "$GROUP_NAME"
  printf '  sudo -n /usr/local/sbin/fips-allow-peer --revoke npub1nope  # expect a refusal from the helper, not a sudo password prompt\n'
fi
