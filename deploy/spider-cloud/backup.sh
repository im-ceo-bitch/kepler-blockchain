#!/usr/bin/env bash
# Cold backup to a public-key encrypted archive. No decryption key on VPS.
set -euo pipefail
umask 077
[[ $EUID == 0 && $# == 3 && $2 =~ ^[A-Fa-f0-9]{40}$ && $3 == --confirm-all-writers-stopped ]] || { echo 'usage: backup.sh NEW_OUTPUT.gpg BACKUP_RECIPIENT_FINGERPRINT --confirm-all-writers-stopped' >&2; exit 2; }
output=$(realpath -m "$1"); [[ ! -e $output && $output != /etc/spider-cloud/* && $output != /var/lib/spider-cloud/* && $output != /opt/spider-cloud/* ]] || exit 2
[[ -d /etc/spider-cloud && -d /var/lib/spider-cloud && -d /root/spider-backup-public ]] || exit 2
for u in spider-cloud-validator@{0,1,2,3}.service spider-cloud-{gateway,relay,mailbox,push}.service; do
  s=$(systemctl show "$u" -p ActiveState --value); [[ $s == inactive || $s == failed ]] || { echo 'active service: backup refused' >&2; exit 1; }
done
# Require public-only recipient ring, with the exact independently reviewed fingerprint.
ring=/root/spider-backup-public
secret_listing=$(gpg --batch --homedir "$ring" --with-colons --list-secret-keys 2>/dev/null)
[[ ! $secret_listing =~ (^|$'\n')sec: ]] || { echo 'secret backup keys forbidden on VPS' >&2; exit 1; }
[[ $(gpg --batch --homedir "$ring" --with-colons --fingerprint "$2" | awk -F: '$1=="fpr"{print toupper($10);exit}') == "${2^^}" ]] || exit 2
# No plaintext backup on disk; do not dereference symlinks. Abort on tar or encryption error.
# Operator must ensure all non-systemd writers also stopped and nginx private config separately retained.
if find /etc/spider-cloud /var/lib/spider-cloud ! -type d ! -type f -print -quit | grep -q .; then echo 'link or special file in backup scope; review paths' >&2; exit 1; fi
tmp=$(mktemp --tmpdir="$(dirname "$output")" .spider-backup.XXXXXXXX)
trap 'rm -f -- "$tmp"' EXIT
# GnuPG uses integrity-protected OpenPGP encryption; signing/verification of backup origin is separate.
tar --numeric-owner -C / -cf - etc/spider-cloud var/lib/spider-cloud | gpg --batch --yes --homedir "$ring" --trust-model always --recipient "${2^^}" --encrypt --output "$tmp"
[[ -s $tmp ]]; chmod 0600 "$tmp"; ln -- "$tmp" "$output"; rm -- "$tmp"; trap - EXIT
printf 'Encrypted backup created. Transfer off VPS and verify decryption in isolated trusted environment.\n'
