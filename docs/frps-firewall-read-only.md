# Read-only rollout for FRP Manager firewall status

## Scope and version gate

This change window publishes firewall observations only. The existing
`frpmanager` SSH account, key, pinned host, dispatcher and sudo rules are
prerequisites. Stop and request a separate access change if the existing
identity cannot execute the exact command
`sudo -n /usr/local/sbin/frp-manager-security-check`, or if the identity can
execute arbitrary privileged commands. Keep firewall apply disabled throughout
this rollout. The OVH Control Center installer provisions sudoers and therefore
is outside this read-only procedure.

The runtime files under review come from
`a03c581b3ff308687eebfa4a70d4922eb5c7ddbc` on
`fix/firewall-reconciliation`. The operator reported UFW `0.36.2-9build1`,
iptables `1.8.11-2ubuntu3` with `nf_tables`, nftables `1.1.6-1` and active
FRPS on OVH. UFW matches the rehearsal. No UFW upgrade is required. Record the
installed FRPS version and recheck all three firewall versions, the active
backend and service state at the start of the change window. Investigate any
unexpected difference before continuing.

The manual IPv4 and IPv6 baseline reported by the operator is `22/tcp`,
`7000/tcp`, `8050/udp`, `20001/tcp` and `25565/tcp`. The policy observes
`8050/udp`, downloads on `20001/tcp` and Minecraft on `25565/tcp`.
Management SSH and the FRPS control listener are outside the observation
policy. Confirm each existing rule's scope and comments against the saved
baseline. Coordinate with the LXC updater owner so a scheduled update cannot
replace the staged release during the window.

## Stage 0 — Prepare and approve the bundle

The [offline rehearsal](../tests/integration/frps_ssh_guest.py) uses a
disposable QEMU guest with no NIC, real FRPS, FRPC, OpenSSH and UFW, and keys
generated inside the guest. The fixture reproduces the reported manual rule
set and the restricted SSH command. Its service adapter starts and stops real
test processes in place of systemd. Both rehearsal cases passed with
FRPS/FRPC `0.71.0`, OpenSSH `10.2p1` and the firewall versions above. The
five manual rules per family survived the approved add and targeted delete.
The actual host's service unit, SSH dispatcher and effective permissions must
still pass the rollout preflight.

Run from the reviewed local checkout. Transfer only the four runtime files and
their manifest through the administrator's approved release channel. Verify
the SHA-256 values against the reviewed copy independently on both hosts.
These instructions do not require a GitHub branch to be published.

```bash
set -euo pipefail
revision=a03c581b3ff308687eebfa4a70d4922eb5c7ddbc
git cat-file -e "$revision^{commit}"
umask 077
bundle=$(mktemp -d)
git archive "$revision" app.py sso_app.py scripts/frps-security-check.py \
    scripts/frps-firewall.py | tar -xf - -C "$bundle"
(
  cd "$bundle"
  sha256sum app.py sso_app.py scripts/frps-security-check.py \
      scripts/frps-firewall.py > SHA256SUMS
  sha256sum -c SHA256SUMS
)
```

Record the bundle SHA-256 manifest, approved runtime revision, operators and
change window. Arrange console access on OVH and the LXC rollback operator.
Before installation, run the existing read-only SSH command from the LXC's
normal service context. Record the result, interface availability, FRPC status
and the current authenticated panel response. Use the existing configuration
and avoid printing identity files, token files or environment values.

## Stage 1 — OVH backup, install and acceptance

Run the following on OVH only after separate rollout authorization. Set
`bundle` to the verified transferred bundle. Retain the root-only backup
location with the change record.

```bash
set -euo pipefail
umask 077
(cd "$bundle" && sha256sum -c SHA256SUMS)
dpkg-query -W ufw iptables nftables
iptables --version
nft --version
systemctl is-active frps.service
frps_pid=$(systemctl show -p MainPID --value frps.service)
"/proc/$frps_pid/exe" --version

ovh_backup=$(mktemp -d /root/frp-observer-ovh.XXXXXXXX)
sudo -l -U frpmanager | tee "$ovh_backup/sudo.before"
systemctl show -p MainPID -p NRestarts frps.service > "$ovh_backup/frps.before"
ufw status verbose > "$ovh_backup/ufw.before"
ufw status numbered > "$ovh_backup/ufw-numbered.before"
iptables-save | sed -E '/^#/d; s/^(:[^[]*)\[[0-9]+:[0-9]+\]$/\1[0:0]/' > "$ovh_backup/iptables.before"
ip6tables-save | sed -E '/^#/d; s/^(:[^[]*)\[[0-9]+:[0-9]+\]$/\1[0:0]/' > "$ovh_backup/ip6tables.before"
cp -a --parents /etc/ufw /etc/default/ufw "$ovh_backup/"
: > "$ovh_backup/absent.txt"
if [[ ! -e /etc/frp-manager && ! -L /etc/frp-manager ]]; then
  printf '%s\n' /etc/frp-manager >> "$ovh_backup/absent.txt"
fi
for path in /usr/local/sbin/frp-manager-security-check \
    /usr/local/sbin/frp-manager-firewall /etc/frp-manager/frps-firewall.json; do
  if [[ -e "$path" ]]; then
    cp -a --parents "$path" "$ovh_backup/"
  else
    printf '%s\n' "$path" >> "$ovh_backup/absent.txt"
  fi
done
(cd "$ovh_backup" && find . -type f ! -name SHA256SUMS -print0 \
    | sort -z | xargs -0 sha256sum > SHA256SUMS)
(cd "$ovh_backup" && sha256sum -c SHA256SUMS)
```

Review the existing sudo and forced-command policy before replacing any file.
Proceed only if the existing account is permissioned for the fixed exporter.
Verify root ownership and that `/usr/local/sbin` and `/etc/frp-manager` and
their parents are protected from service-account writes. Review an existing
firewall policy or pending transaction before replacing it. This stage expects
no active reconciliation, and creates no firewall state directory.

```bash
if [[ -e /var/lib/frp-manager-firewall/pending.json ]]; then
  printf '%s\n' 'Existing firewall transaction requires administrator review.' >&2
  exit 1
fi
stage=$(mktemp -d)
if [[ ! -e /etc/frp-manager && ! -L /etc/frp-manager ]]; then
  install -d -o root -g root -m 0755 /etc/frp-manager
fi
install -m 0644 "$bundle/scripts/frps-firewall.py" "$stage/frps-firewall.py"
install -m 0644 "$bundle/scripts/frps-security-check.py" "$stage/frps-security-check.py"
/usr/bin/python3 -m py_compile "$stage/frps-firewall.py" "$stage/frps-security-check.py"
cat > "$stage/frps-firewall.json" <<'JSON'
{"version":1,"apply_enabled":false,"ipv6":true,"ports":[
  {"protocol":"udp","port":8050},
  {"protocol":"tcp","port":20001},
  {"protocol":"tcp","port":25565}
]}
JSON
/usr/bin/python3 -m json.tool "$stage/frps-firewall.json" >/dev/null

install -o root -g root -m 0600 "$stage/frps-firewall.json" /etc/frp-manager/.frps-firewall.new
mv -T /etc/frp-manager/.frps-firewall.new /etc/frp-manager/frps-firewall.json
install -o root -g root -m 0755 "$stage/frps-firewall.py" /usr/local/sbin/.frp-manager-firewall.new
mv -T /usr/local/sbin/.frp-manager-firewall.new /usr/local/sbin/frp-manager-firewall
install -o root -g root -m 0755 "$stage/frps-security-check.py" /usr/local/sbin/.frp-manager-security-check.new
mv -T /usr/local/sbin/.frp-manager-security-check.new /usr/local/sbin/frp-manager-security-check

/usr/local/sbin/frp-manager-firewall --status
/usr/local/sbin/frp-manager-security-check
cmp "$ovh_backup/etc/ufw/user.rules" /etc/ufw/user.rules
cmp "$ovh_backup/etc/ufw/user6.rules" /etc/ufw/user6.rules
ufw status verbose | diff -u "$ovh_backup/ufw.before" -
iptables-save | sed -E '/^#/d; s/^(:[^[]*)\[[0-9]+:[0-9]+\]$/\1[0:0]/' | diff -u "$ovh_backup/iptables.before" -
ip6tables-save | sed -E '/^#/d; s/^(:[^[]*)\[[0-9]+:[0-9]+\]$/\1[0:0]/' | diff -u "$ovh_backup/ip6tables.before" -
systemctl show -p MainPID -p NRestarts frps.service | diff -u "$ovh_backup/frps.before" -
sudo -l -U frpmanager | diff -u "$ovh_backup/sudo.before" -
```

Accept OVH only when the status reports exactly three observed
`rule_present` endpoints and the security exporter returns usable JSON both
locally and through the existing pinned SSH identity. The persistent UFW
files and live rule tables must match the baseline, effective SSH permissions
must remain as recorded, and the FRPS PID and restart count must match.
Investigate any mismatch before staging the LXC. Production checks use
`--status` only. The apply rehearsal and its dry-run belong in the guest.

## Stage 2 — LXC backup, install and acceptance

Set `bundle` to the verified copy on the LXC. Confirm that the active unit
uses `/opt/frp-manager` and the existing Python environment. Retain the
currently deployed revision record and the backup with the change ticket.
Stop only the FRP Manager web service while installing the paired modules.
The FRPC process and its worker continue using their existing configuration.

```bash
set -euo pipefail
umask 077
(cd "$bundle" && sha256sum -c SHA256SUMS)
lxc_backup=$(mktemp -d /root/frp-observer-lxc.XXXXXXXX)
cp -a /opt/frp-manager/app.py /opt/frp-manager/sso_app.py "$lxc_backup/"
if [[ -f /var/lib/frp-manager/deployed-revision ]]; then
  cp -a /var/lib/frp-manager/deployed-revision "$lxc_backup/"
fi
systemctl show -p MainPID -p NRestarts frpc.service > "$lxc_backup/frpc.before"
(cd "$lxc_backup" && find . -type f ! -name SHA256SUMS -print0 \
    | sort -z | xargs -0 sha256sum > SHA256SUMS)
(cd "$lxc_backup" && sha256sum -c SHA256SUMS)

stage=$(mktemp -d)
install -m 0644 "$bundle/app.py" "$stage/app.py"
install -m 0644 "$bundle/sso_app.py" "$stage/sso_app.py"
/opt/frp-manager/venv/bin/python -m py_compile "$stage/app.py" "$stage/sso_app.py"
for file in app.py sso_app.py; do
  install -o root -g root -m 0644 "$stage/$file" "/opt/frp-manager/.$file.new"
done
systemctl stop frp-manager.service
mv -T /opt/frp-manager/.app.py.new /opt/frp-manager/app.py
mv -T /opt/frp-manager/.sso_app.py.new /opt/frp-manager/sso_app.py
systemctl start frp-manager.service
systemctl is-active frp-manager.service
curl --fail --silent --show-error --retry 5 --retry-connrefused \
    --max-time 3 http://127.0.0.1:8088/api/health
systemctl show -p MainPID -p NRestarts frpc.service | diff -u "$lxc_backup/frpc.before" -
```

Accept the LXC only when the health endpoint reports `running`, unauthenticated
`/api/health/tunnels` returns HTTP 401, and an authorized viewer sees independent
Proxy status and OVH UFW rule columns. The three in-scope endpoints should
show Present when displayed. The response retains
`public_reachability: "not_checked"`. Compare FRPC status with the pre-change
snapshot. For any application reachability check, use a separately authorized
normal client probe and record its result apart from dashboard state. Verify
the SSH outage behavior in staging, without interrupting the production SSH
path. Record the installed files' digests and leave the updater's deployed
revision marker under its existing release procedure.

## Stage 3 — Rollback criteria and actions

Rollback on invalid exporter responses, unexpected access, any unexpected UFW
difference, FRPS or FRPC process changes, web startup failure, or incorrect
API/firewall mapping. Preserve the observed state and logs privately before
restoring files. For an unexpected firewall difference, stop the rollout and
escalate to the firewall administrator. Restoring application files cannot
restore firewall rules.

1. On the LXC, verify `$lxc_backup/SHA256SUMS`. Stage both saved modules in
   `/opt/frp-manager` with their recorded owners and modes. Stop
   `frp-manager.service`, atomically replace both modules, start it, and
   repeat the health, authentication and FRPC PID checks. Restore a revision
   marker only if the approved release path changed it during this rollout.
2. On OVH, verify `$ovh_backup/SHA256SUMS`. Restore the saved security
   exporter through an atomic rename, followed by the saved helper and policy
   using their original modes. Withdraw files created in this rollout only
   when their paths are listed in `absent.txt`. If the policy directory was
   created by the rollout, remove it only if it is empty after file rollback.
   The SSH dispatcher and sudo configuration are outside file rollback.
3. Repeat both live rule-table comparisons, both persistent UFW file
   comparisons, the FRPS PID check and the original pinned SSH call. Record
   the reason, restored revision or file hashes, and the outcome. Keep backups
   until the change owner closes the rollout.
