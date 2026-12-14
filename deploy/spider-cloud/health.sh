#!/usr/bin/env bash
# Local host health. No private state, tokens, message metadata or logs read.
set -euo pipefail
[[ $# == 1 && ( $1 == pilot || $1 == pilot-with-push ) ]] || { echo 'usage: health.sh pilot|pilot-with-push' >&2; exit 2; }
units=(spider-cloud-validator@{0,1,2,3}.service spider-cloud-gateway.service spider-cloud-relay.service spider-cloud-mailbox.service)
[[ $1 != pilot-with-push ]] || units+=(spider-cloud-push.service)
failed=0
for u in "${units[@]}"; do
  if systemctl is-active --quiet "$u"; then printf '%s active\n' "$u"; else printf '%s NOT_ACTIVE\n' "$u"; failed=1; fi
done
# Resource alarms, not capacity claims.
used=$(df -P /var/lib/spider-cloud | awk 'END{gsub(/%/,"",$5);print $5}')
mem=$(awk '/^MemAvailable:/{print int($2/1024)}' /proc/meminfo)
printf 'disk_percent=%s available_ram_mib=%s\n' "$used" "$mem"
[[ $used =~ ^[0-9]+$ && $mem =~ ^[0-9]+$ ]] || exit 2
((used < 85 && mem >= 256)) || failed=1
exit "$failed"
