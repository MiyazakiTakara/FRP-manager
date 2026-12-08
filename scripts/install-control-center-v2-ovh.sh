#!/usr/bin/env bash
# Run from a reviewed checkout on OVH, as root.
set -Eeuo pipefail
umask 077
case "${*}" in
  ""|--with-firewall) ;;
  *) echo "Usage: $0 [--with-firewall]" >&2; exit 1 ;;
esac
[[ "$#" -le 1 ]] || { echo "Expected at most one option" >&2; exit 1; }
[[ "${EUID}" -eq 0 ]] || { echo "Must run as root" >&2; exit 1; }
[[ -f /etc/frp/frps.toml ]] || { echo "No FRPS configuration on this host" >&2; exit 1; }
id frpmanager >/dev/null || { echo "Restricted SSH account is missing" >&2; exit 1; }
sources=(scripts/frps-metrics.py scripts/frps-security-check.py scripts/backup-config.py)
if [[ "${1:-}" == --with-firewall ]]; then
  sources+=(scripts/frps-firewall.py)
fi
/usr/bin/python3 -m py_compile "${sources[@]}"

sudoers_stage=""
trap 'if [[ -n "${sudoers_stage}" ]]; then rm -f -- "${sudoers_stage}"; fi' EXIT
for entry in "scripts/frps-metrics.py:frp-manager-metrics" "scripts/frps-security-check.py:frp-manager-security-check"; do
  source_file="${entry%%:*}"
  target="${entry#*:}"
  install -o root -g root -m 0755 "${source_file}" "/usr/local/sbin/${target}"
  sudoers_stage="$(mktemp /etc/sudoers.d/.frp-manager.XXXXXXXX)"
  printf 'frpmanager ALL=(root) NOPASSWD: /usr/local/sbin/%s ""\n' "${target}" > "${sudoers_stage}"
  chmod 0440 "${sudoers_stage}"
  visudo -cf "${sudoers_stage}"
  mv -fT -- "${sudoers_stage}" "/etc/sudoers.d/${target}"
  sudoers_stage=""
done
install -o root -g root -m 0755 scripts/backup-config.py /usr/local/sbin/frp-manager-backup-config
install -d -o root -g root -m 0700 /var/backups/frp-manager
echo "Optional read-only OVH helpers installed. FRPS was NOT restarted or reconfigured."
echo "Traffic counters remain unavailable unless local FRPS dashboard is enabled."

if [[ "${1:-}" == --with-firewall ]]; then
  install -d -o root -g root -m 0700 /var/lib/frp-manager-firewall
  install -o root -g root -m 0755 scripts/frps-firewall.py /usr/local/sbin/frp-manager-firewall
  echo "Local administrator firewall tool installed. Supply a reviewed policy before use."
fi
