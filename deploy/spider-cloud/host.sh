#!/usr/bin/env bash
# Explicit operator actions. Never starts a node, creates genesis or changes live state.
set -euo pipefail
umask 077
[[ $EUID == 0 && $(uname -s) == Linux && $(uname -m) == x86_64 ]] || { echo 'root Linux x86_64 required' >&2; exit 2; }
root=/opt/spider-cloud
etc=/etc/spider-cloud
state=/var/lib/spider-cloud
units=(spider-cloud-validator@.service spider-cloud-gateway.service spider-cloud-relay.service spider-cloud-mailbox.service spider-cloud-push.service)
users=(spider-v0 spider-v1 spider-v2 spider-v3 spider-gateway spider-relay spider-mailbox)
fail(){ echo "BLOCKED: $*" >&2; exit 1; }
require_stopped(){
  for unit in spider-cloud-validator@{0,1,2,3}.service "${units[@]:1}"; do
    status=$(systemctl show "$unit" -p ActiveState --value) || fail 'cannot inspect services'
    [[ "$status" == inactive || "$status" == failed ]] || fail 'stop all Spider Cloud services first'
  done
  # This does not inspect other hosts; operator must fence original MacBook separately.
}
case ${1:-} in
  bootstrap)
    [[ $# == 3 && $3 =~ ^[0-9a-f]{64}$ ]] || fail 'bootstrap PUBLIC_KEY EXPECTED_SHA256 (independently verified)'
    for tool in python3 openssl readelf systemctl nginx curl gpg ufw flock; do command -v "$tool" >/dev/null || fail "missing $tool"; done
    curl --version | grep -q HTTP2 || fail 'curl needs HTTP/2'
    [[ ! -e "$etc/release.pub.pem" && ! -e "$etc/release.fingerprint" ]] || fail 'trust already configured; never overwrite pin automatically'
    [[ -f $2 && ! -L $2 ]] || fail 'regular public key required'
    install -d -o root -g root -m 0755 "$root" "$root/releases" "$etc" "$state"
    trap 'rm -f "$etc/.release.pub.tmp"' EXIT
    install -o root -g root -m 0644 "$2" "$etc/.release.pub.tmp"
    actual=$(openssl pkey -pubin -in "$etc/.release.pub.tmp" -outform DER | sha256sum | cut -d' ' -f1)
    [[ "$actual" == "$3" ]] || fail 'trust fingerprint mismatch'
    [[ $(openssl pkey -pubin -in "$etc/.release.pub.tmp" -outform DER | od -An -tx1 -N12 | tr -d ' \n') == 302a300506032b6570032100 ]] || fail 'Ed25519 required'
    for u in "${users[@]}"; do
      if ! id "$u" >/dev/null 2>&1; then useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin "$u"; fi
      [[ $(id -gn "$u") == "$u" ]] || fail "unexpected group for $u"
    done
    for i in 0 1 2 3; do install -d -o "spider-v$i" -g "spider-v$i" -m 0700 "$state/validator-$i"; done
    for name in gateway relay mailbox; do install -d -o "spider-$name" -g "spider-$name" -m 0700 "$state/$name"; done
    install -d -o spider-mailbox -g spider-mailbox -m 0700 "$state/push"
    mv -T "$etc/.release.pub.tmp" "$etc/release.pub.pem"
    printf '%s\n' "$3" > "$etc/release.fingerprint"; chmod 0644 "$etc/release.fingerprint"
    echo 'Host layout and trust pin created. No services started.'
    ;;
  select)
    [[ $# == 3 && $2 =~ ^[1-9][0-9]{0,18}$ && $3 == --confirm-stopped ]] || fail 'select SEQUENCE --confirm-stopped'
    require_stopped
    [[ ! -e $etc/migration-approved ]] || fail 'remove prior migration approval after fencing all writers'
    exec 9>"$root/.stage.lock"; flock -x 9
    dir="$root/releases/$2"; [[ -d $dir && ! -L $dir && -f $dir/manifest.json ]] || fail 'verified staged release required'
    # Root-only release tree was verified by stage. Recheck bytes before selection.
    python3 -I - "$dir" "$2" <<'PY'
import hashlib,json,pathlib,sys,stat
p=pathlib.Path(sys.argv[1]); m=json.loads((p/'manifest.json').read_text()); 
if m['sequence']!=int(sys.argv[2]) or m['scope']!='single-host-pilot': raise SystemExit('manifest mismatch')
for n,v in m['files'].items():
    f=p/n; s=f.lstat(); 
    if not (stat.S_ISREG(s.st_mode) and s.st_uid==0 and s.st_size==v['size'] and stat.S_IMODE(s.st_mode)==v['mode']): raise SystemExit('file metadata mismatch');
    with f.open('rb') as stream:
        if hashlib.file_digest(stream,'sha256').hexdigest()!=v['sha256']: raise SystemExit('file hash mismatch')
PY
    if [[ -L $root/current ]]; then old=$(basename "$(readlink "$root/current")"); [[ $old =~ ^[1-9][0-9]{0,18}$ && $2 -gt $old ]] || fail 'downgrade/reselection forbidden'; elif [[ -e $root/current ]]; then fail 'unexpected current path'; fi
    for unit in "${units[@]}"; do install -o root -g root -m 0644 "$dir/systemd/$unit" "/etc/systemd/system/$unit"; done
    ln -s "releases/$2" "$root/.current.$$"; mv -Tf "$root/.current.$$" "$root/current"
    systemctl daemon-reload
    echo 'Release selected; nothing enabled or started. BLOCK 04 migration approval still required.'
    ;;
  status)
    for u in spider-cloud-validator@{0,1,2,3}.service "${units[@]:1}"; do
      systemctl show "$u" -p Id -p ActiveState -p SubState -p MemoryCurrent -p NRestarts --no-pager || true
    done
    df -h "$state"; free -m
    ;;
  *) fail 'commands: bootstrap PUBLIC_KEY FINGERPRINT | select SEQUENCE --confirm-stopped | status' ;;
esac
