# Continuous FRPS firewall synchronization

The LXC timer sends a fresh inventory to OVH over pinned SSH. The
coordinator holds the tunnel worker's shared lock from inventory collection
through the SSH reply. It checks private FRPC history against the active
configuration, checks that FRPC stayed up during the read, and sends only
proxy names, protocols, ports, registration status, versions and hashes.
OVH checks the exact endpoint against both the administrator policy and
FRPS `allowPorts`, checks UFW and live filters, and accepts an opening only
for a public listener owned by the active FRPS process.

The OVH receiver operates on one endpoint per tick. The private audit on
OVH records its new rule owner and FRPC version. The receiver only closes a
matching owned rule after a later, successful, isolated panel deletion
appears in history, the current inventory leaves that endpoint unused, and
the endpoint has no listener. A conflicting, ambiguous, expired or changed
snapshot prevents action. A history restore or edit that removes an endpoint
without an isolated delete requires administrator review. The inspector
examines the most recent 65 versions. A removal older than the retained
evidence window requires review. If the receiver sees an unknown FRP
ownership tag, it stops for a review of that tag.

Both IPv4 and IPv6 are reconciled when enabled. Fully matching manual rules
continue to provide their existing access. Partial pairs, overlaps and
protected infrastructure are excluded from changes. Rules outside the
planned endpoint retain their order. A rollback of a managed rule can
restore that rule at the end of its address family's rules, after verifying
that no conflicting rules overlap the endpoint. If global UFW state
diverges, the receiver retains a pending marker and refuses further writes.
The current panel worker restarts FRPC during operator-initiated tunnel
changes, so plan those changes for a reconnect window.

## Preflight and staged release

1. Confirm this exact reviewed revision, the running FRPC and FRPS builds,
   UFW versions, synchronized clocks, pinned host keys and console access.
   Record the three existing tunnel states and probe their established
   access paths. Capture UFW status, persistent files and live IPv4/IPv6
   filter tables, FRPS configuration and service state, the LXC live FRPC
   configuration and private history, and the firewall audit and SSH
   grants. Store root-only SHA-256 manifests. Check backups before proceeding.
2. Confirm the previous retirement journal contains its terminal result
   and expiry. Ensure its watcher and expiry timer are disabled, the
   expired policy is archived, all old pilot rules are accounted for,
   and `pending.json` is absent. Leave the established read-only observer
   credentials and firewall rules intact. Keep the existing addition
   policy's `apply_enabled` false and `write_ports` empty.
3. On OVH install `scripts/reconcile-frps-firewall.py` as
   `/usr/local/sbin/frp-manager-firewall-reconcile` and install the
   reviewed `frps-firewall.py` at its existing path.
   Install `scripts/frps-firewall-receiver.sh` as
   `/usr/local/sbin/frp-manager-firewall-receiver`, all root-owned, mode
   `0755`. Provision a dedicated password-locked SSH identity with a
   root-owned authorized key file, a single
   `restrict,command="/usr/local/sbin/frp-manager-firewall-receiver"`
   key and one validated sudoers entry:

   ```sudoers
   frp-sync-ovh ALL=(root) NOPASSWD: /usr/local/sbin/frp-manager-firewall-reconcile receiver
   ```

   Use a separate root-readable client key specific to the coordinator.
   Deny shell, forwarding, and unrelated commands in an actual SSH probe.
   Show that the existing SSH observer grants still match the backup.
4. Publish root-owned OVH policy
   `/etc/frp-manager/frps-firewall-automation.json`, mode `0600`,
   atomically. Stage with `apply_enabled:false` and the explicit
   administrator-approved ranges. Single ports use equal start/end values.
   The following initial policy gives zero write scope:

   ```json
   {"version":1,"apply_enabled":false,"ipv6":true,"tcp":[],"udp":[],"protected_ports":[22,7000]}
   ```

   The infrastructure port list applies to both protocols. TCP/UDP 22
   and the configured FRPS control listeners are protected independently.
   Only individual registered endpoints can be opened.
5. On LXC install the same reconciler and both
   `frp-manager-firewall-sync` systemd units. The coordinator uses the
   existing root-only history inspector and tunnel worker status function
   at their reviewed install paths. Use the fixed systemd service without
   capabilities, with a read-only filesystem view, and with client identity
   access confined to root. Install
   `deploy/frp-manager-firewall-sync.conf` in `/etc/tmpfiles.d` and apply
   it with `systemd-tmpfiles --create frp-manager-firewall-sync.conf`.
   This creates the shared lock after a reboot, before any tunnel changes.
   Verify the service identity can traverse the private state directory
   with its capability set empty. On LXC installations where
   `/var/lib/frp-manager` is owned by `frpmanager-svc` with mode `0700`,
   back up that directory's ACL with `getfacl -p`, then grant only search
   permission for UID 0 with `setfacl -m u:root:--x /var/lib/frp-manager`.
   Confirm the worker history database remains root-owned and mode `0600`,
   and the group and other ACL entries still grant no access.
   Publish root-owned
   `/etc/frp-manager/firewall-coordinator.json` mode `0600`:

   ```json
   {"destination":"frp-sync-ovh@ovh.example","identity":"/etc/frp-manager/firewall-sync/id_ed25519","known_hosts":"/etc/frp-manager/firewall-sync/known_hosts"}
   ```

   Inspect and verify both units. Run the fixed service once while OVH writes
   are disabled. The receiver performs a dry-run for each otherwise eligible
   action and logs its plan through the coordinator. Compare both live and
   persisted rules and check all existing tunnels before enabling the timer.
6. Enable the timer under the approved service window. Keep writes disabled
   until several complete read-only cycles match the expected plan and the
   administrator approves the explicit scope. Within that scope, stage the
   root-owned policy with `apply_enabled:true` atomically. Confirm the audit
   and compare the preserved production rules while testing separate canary
   tunnels. Check their public TCP and UDP client paths, then remove the
   canaries through the panel in an agreed reconnect window. Require both
   owned families to disappear and every unrelated rule to match the
   snapshot. A host restart needs its own isolated acceptance test.

## Emergency stop and rollback

On OVH atomically publish the same policy with `apply_enabled:false` under
the production firewall lock, `/var/lib/frp-manager-firewall/sync.lock`.
Block further dispatches with
`systemctl disable --now frp-manager-firewall-sync.timer` on LXC and check
the service state. Stopping a running job during a transaction can leave
an uncertain OVH result. Read the audit, lock state, `pending.json`, both
families' persistent and live rules, and the ownership history before
deciding any follow-up. Preserve the pending marker and the audit. Do not
retry the same operation or restore entire UFW tables during an incident.
Restore the previous application files and permissions only after the
receiver and timer are stopped. If the search ACL was added, restore the
saved directory ACL with `setfacl --restore`. Keep the policy disabled. Removing the
dedicated receiver grant and key revokes the coordinator independently.
Existing managed allowances remain in place on an emergency stop.

The continuous journal is `/var/lib/frp-manager-firewall/automation.jsonl`.
It is both an audit and ownership record. Preserve it in backup and never
rotate it away without an administrator-reviewed ownership migration.
The 1 MiB read cap stops reconciliation safely. Watch journal growth and
disk availability. During an outage, failed or unknown evidence leaves
owned rules in their last verified configuration.

## Isolated test invocation

The standard unit suite uses `python -m unittest discover -s tests`.
The comprehensive guest test uses the same offline systemd guest
requirements as the retirement rehearsal, plus the continuous scripts and
units at the paths above. Run
`python /test/tests/integration/frps_continuous_guest.py` inside the guest.
Attach a disposable, freshly formatted ext4 virtio disk as `/dev/vda`
with QEMU configured without a network adapter. The test stores its own
managed rule and history on that disk. Shut down the guest and boot again
with the same disk. The second test invocation verifies a different kernel
boot ID, loads the saved state, exercises the timer and SSH path, and
requires the test rule to be closed by normal reconciliation.
