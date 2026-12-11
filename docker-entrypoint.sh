#!/bin/sh
# rustyMind container entrypoint: who the service runs as, who owns its files, which time zone.
#
#   PUID, PGID    numeric user and group the service runs as (default 1000 and 1000)
#   UMASK         umask of the service, which decides the mode of the files it creates (default 022)
#   TZ            time zone for log lines, audit timestamps and the knowledge-base write dates
#                 (an IANA name such as Europe/Berlin; default UTC)
#   CHOWN_DATA    true (default): on start, give the data directory (DATA_DIR, default /data) to
#                 PUID:PGID, so a fresh bind mount works without a manual chown. false: leave it alone.
#
# The container starts as root only to do that, then drops to PUID:PGID before the service runs. When
# the container is already started as another user (`user:` in compose, `--user` in docker run), none
# of this can apply: the service simply runs as that user, and PUID, PGID and CHOWN_DATA are ignored.

set -eu

say() { printf 'rustymind-entrypoint: %s\n' "$*" >&2; }

umask "${UMASK:-022}" 2>/dev/null || { say "UMASK ${UMASK:-} is not a valid umask (for example 022 or 027)"; exit 1; }

TZ="${TZ:-UTC}"
export TZ
case "$TZ" in
  UTC | utc | Etc/UTC) ;;
  *[0-9]*) ;; # a POSIX rule such as CET-1CEST: the service reads it as it is
  *)
    if [ ! -f "/usr/share/zoneinfo/$TZ" ]; then
      say "TZ=$TZ is not a time zone known to this image (expected an IANA name such as Europe/Berlin)"
      exit 1
    fi
    ;;
esac

if [ "$(id -u)" != "0" ]; then
  if [ -n "${PUID:-}" ] && [ "$PUID" != "$(id -u)" ]; then
    say "started as uid $(id -u), so PUID=$PUID cannot apply; use one of them, not both"
  fi
  exec /usr/local/bin/rustymind "$@"
fi

PUID="${PUID:-1000}"
PGID="${PGID:-1000}"
case "$PUID$PGID" in
  *[!0-9]* | "") say "PUID and PGID must be plain numbers, got PUID=$PUID PGID=$PGID"; exit 1 ;;
esac
if [ "$PUID" = "0" ] || [ "$PGID" = "0" ]; then
  say "refusing to run the service as root: set PUID and PGID to a normal user (for example 1000)"
  exit 1
fi

DATA_DIR="${DATA_DIR:-/data}"
if [ "${CHOWN_DATA:-true}" = "true" ] && [ -d "$DATA_DIR" ]; then
  # only what is not already right, so a start with correct ownership writes nothing
  find "$DATA_DIR" -xdev \( ! -uid "$PUID" -o ! -gid "$PGID" \) -exec chown -h "$PUID:$PGID" {} + 2>/dev/null \
    || say "could not change the owner of everything in $DATA_DIR (read-only volume?); continuing"
fi

# git (the optional mirrors) wants a writable home, and the user may have no entry in /etc/passwd
export HOME=/tmp
exec setpriv --reuid="$PUID" --regid="$PGID" --clear-groups /usr/local/bin/rustymind "$@"
