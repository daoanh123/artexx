#!/bin/sh
# Drop root before starting ScopeWeaver. The agent runs model-written shell
# commands, so the server must not run as root inside the container.
# SCOPEWEAVER_UID / SCOPEWEAVER_GID pick the account (default 10001); set them
# to your host user's ids so files in the mounted ./data and ./skills stay yours.
set -eu
if [ "$(id -u)" != "0" ]; then
  exec /app/start.sh "$@"
fi
uid="${SCOPEWEAVER_UID:-10001}"
gid="${SCOPEWEAVER_GID:-$uid}"
case "$uid$gid" in *[!0-9]*) echo "[ScopeWeaver] SCOPEWEAVER_UID/GID must be numeric" >&2; exit 1 ;; esac
if [ "$uid" = "0" ]; then
  echo "[ScopeWeaver] SCOPEWEAVER_UID=0 keeps root; refusing" >&2
  exit 1
fi
mkdir -p /app/data /app/home
# /app holds the binary (self-update replaces it) and the JWT signing key.
chown "$uid:$gid" /app /app/scopeweaver /app/home
chmod 0700 /app/home
# Re-own the mounted data only when it is not already the target owner (first
# start after upgrading from a root container), to avoid a slow chown every boot.
for dir in /app/data /app/skills; do
  if [ -d "$dir" ] && [ "$(stat -c %u "$dir")" != "$uid" ]; then
    chown -R "$uid:$gid" "$dir"
  fi
done
export HOME=/app/home
exec setpriv --reuid="$uid" --regid="$gid" --clear-groups /app/start.sh "$@"
