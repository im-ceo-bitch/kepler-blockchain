#!/usr/bin/env bash
# Fresh dedicated VPS only. Keep console access; no flush/reset of existing rules.
set -euo pipefail
[[ $EUID == 0 && $# == 6 && $6 == --confirm-console-access ]] || { echo 'usage: firewall.sh ADMIN_CIDR SSH_PORT HTTPS_PORT RELAY_PORT MAILBOX_PORT --confirm-console-access' >&2; exit 2; }
python3 -I - "$@" <<'PY'
import ipaddress,sys
network=ipaddress.ip_network(sys.argv[1],strict=False)
if not network.prefixlen: raise SystemExit('restricted admin network required')
p=list(map(int,sys.argv[2:6])); 
if not all(1<=x<=65535 for x in p) or len(set(p))!=4: raise SystemExit('invalid ports')
if not all(x>=1024 for x in p[2:]) or any(29400<=x<=29430 or 29310<=x<=29330 for x in p): raise SystemExit('private RPC range forbidden')
PY
# Do not silently remove pre-existing permissive rules; require pristine inactive UFW.
status=$(LC_ALL=C ufw status); [[ $status == 'Status: inactive' ]] || { echo 'Existing active firewall: inspect/manual merge required' >&2; exit 1; }
added=$(LC_ALL=C ufw show added); [[ $added == 'Added user rules (see ufw status for running firewall):' ]] || { echo 'Existing rules: inspect/manual merge required' >&2; exit 1; }
ufw default deny incoming
ufw default allow outgoing
ufw allow from "$1" to any port "$2" proto tcp
ufw allow "$3/tcp"
ufw allow "$4/tcp"
ufw allow "$4/udp"
ufw allow "$5/tcp"
ufw --force enable
ufw status verbose
