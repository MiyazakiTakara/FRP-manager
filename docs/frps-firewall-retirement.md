# One-port retirement rehearsal and maintenance procedure

This pilot covers only panel tunnel `firewall-test`, public `20099/tcp`. Both
UFW entries must belong to transaction
`frp-manager-sync-1c5524e156ed414dbfbd916d504c9e82`. The current panel worker
validates and writes FRPC configuration, then restarts the entire
`frpc.service` on deletion. Existing proxies can disconnect briefly. Patryk
can confirm the panel deletion only in a separately authorized window that
allows that interruption. This procedure leaves the firewall observer and
the regular add policy read-only.

## Scope and proof

- The OVH retirement commands use the same lock, private audit and pending
  transaction marker as adds. A separate root-only policy identifies one
  tunnel, one protocol/port, one completed addition transaction and one
  approved FRPC history baseline.
- The watcher uses the existing pinned administrator SSH sessions toward
  both LXC and OVH. It samples the root-owned FRPC state under the existing
  worker lock and compares the live config with the private SQLite history.
  It accepts only the immediate next successful deletion of the designated
  tunnel, with no other config change or port reuse. It sends a bounded
  receipt to the root helper. The exporter and panel gain no SSH permissions.
- An absent socket by itself can be a reconnect. The root helper requires
  the verified deletion receipt and an active FRPS process with no matching
  listener. It verifies the audited owner, exact IPv4 and IPv6 rules, and
  absence of competing rules. The rules must occupy the last inbound
  position in their address families so their original order is restorable.
- A dry-run outputs the readiness state and, when ready, a SHA-256 plan.
  The watcher invokes the automatic apply once for that scope and digest.
  It terminates on SSH errors, inconsistent evidence or timeout. If an apply
  reply is lost, inspect the OVH journal and pending marker before any retry.

## 1. Stage with writes disabled

Obtain the maintenance approval, reserve both hosts for this operation, and
pause concurrent tunnel/firewall edits by coordinating with their owners.
Verify the expected three existing tunnel states and the response on the test
port. Save and verify backups of the OVH policy, helper, existing UFW rule
files, live IPv4/IPv6 rules, and FRPS PID. On LXC back up the FRPC configuration,
audit history and current tunnel/FRPC state using the existing root backup
procedure. Keep backups root-only. Gate any staged helper replacement by the
reviewed commit hash and a verified file digest.

Capture a fresh baseline with the inspector over the pinned root LXC
connection. Use the existing trusted key paths and known-hosts file.

```bash
ssh -F /dev/null -i "$LXC_KEY" -o IdentitiesOnly=yes -o BatchMode=yes \
  -o StrictHostKeyChecking=yes -o HostKeyAlgorithms=ssh-ed25519 \
  -o "UserKnownHostsFile=$KNOWN_HOSTS" "$LXC_ADMIN" \
  '/usr/bin/python3 - inspect' < scripts/watch-firewall-retirement.py
```

The observation policy stays at `apply_enabled:false` and
`write_ports:[]`; keep all four observation entries during the rehearsal.
Place the following policy at `/etc/frp-manager/frps-firewall-retire.json`
on OVH as root:root, mode `0600`. Use the freshly captured version and
digest. The values below document the verified preflight baseline. Any
change requires review before proceeding.

```json
{
  "version": 1,
  "apply_enabled": false,
  "ipv6": true,
  "tunnel": "firewall-test",
  "protocol": "tcp",
  "port": 20099,
  "owner": "frp-manager-sync-1c5524e156ed414dbfbd916d504c9e82",
  "baseline_version": 6,
  "baseline_sha256": "6f69ce5be14b65204f99dedaf3ea843dc515dbab16f989e2be1817e5b64d435f"
}
```

Run the installed helper on OVH with
`frp-manager-firewall --retire-dry-run </dev/null`. It must report
`retire: "20099/tcp"`, the above owner, `listener: "frps"`,
`apply_enabled: false`, and `ready: false`. Confirm that rule tables and
persistent files match the backup.

## 2. Arm, then confirm the panel delete

Only inside the approved interruption window, set `apply_enabled:true` in
the retirement policy. Keep the addition policy read-only. Start the watcher
on the operator workstation using the same pinned SSH identities. Use the
freshly approved baseline version and hash.

```bash
python3 scripts/watch-firewall-retirement.py watch \
  --lxc "$LXC_ADMIN" --lxc-key "$LXC_KEY" \
  --ovh "$OVH_ADMIN" --ovh-key "$OVH_KEY" --known-hosts "$KNOWN_HOSTS" \
  --owner frp-manager-sync-1c5524e156ed414dbfbd916d504c9e82 \
  --baseline-version "$BASELINE_VERSION" --baseline-sha256 "$BASELINE_SHA256" \
  --timeout 180
```

Patryk can click Delete for `firewall-test` only after the watcher prints
`ARMED` and the operator confirms the authorized window is active. The
watcher waits for the recorded panel success and FRPS listener withdrawal.
It previews and applies the exact ordered removal of the two owned UFW
entries. It installs no timer or helper privileges on the LXC service user.

## 3. Acceptance and recovery

Set the retirement policy back to `apply_enabled:false` upon success,
timeout or error. Verify that only the two exact managed entries were
removed from live IPv4/IPv6 and persistent UFW state. Confirm test HTTP stops
working, `firewall-test` is absent from FRPC, and the original three tunnels
return to `running / Present`. Check their normal client paths, verify
unrelated rules and effective SSH permissions, and save the audit evidence.
The expected FRPC restart belongs to the panel deletion. FRPS should remain
on its original PID.

On partial failure, the helper restores only the originally tagged entries
and verifies the complete preflight rule table. If other changes prevent safe
restoration or the helper cannot prove it completed, keep the pending marker,
disarm the policy, and stop for administrator review. Do not retry blindly
or delete rules manually as a substitute for the automation. An SSH outage
after a successful apply is an uncertain outcome until the logs, rules, and
pending marker have been checked. The firewall rollback restores rules only.
Any FRPC restore is a separate approved action that can restart FRPC again.
