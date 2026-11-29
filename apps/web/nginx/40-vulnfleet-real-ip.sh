#!/bin/sh
# Writes the trusted reverse proxies (VULNFLEET_TRUSTED_PROXIES, comma-separated CIDRs)
# so that $remote_addr is the browser's address behind an Ingress controller. Only
# addresses listed here may set X-Forwarded-For; by default none is trusted.
set -eu
out=/tmp/vulnfleet-real-ip.inc
: > "$out"
list="${VULNFLEET_TRUSTED_PROXIES:-}"
[ -z "$list" ] && exit 0
for cidr in $(echo "$list" | tr ',' ' '); do
  case "$cidr" in
    *[!0-9a-fA-F.:/]*) echo "$0: invalid CIDR in VULNFLEET_TRUSTED_PROXIES: $cidr" >&2; exit 1 ;;
  esac
  echo "set_real_ip_from $cidr;" >> "$out"
done
echo "real_ip_header X-Forwarded-For;" >> "$out"
echo "real_ip_recursive on;" >> "$out"
