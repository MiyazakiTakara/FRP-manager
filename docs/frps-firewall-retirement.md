# Supervised retirement for firewall-test on 20099/TCP

This procedure covers only `firewall-test` and its two owned UFW entries.
The panel worker restarts the entire `frpc.service` when changing the
tunnel. Run the next live rehearsal only in a separately approved service
window that allows a brief reconnect of the existing tunnels.

## Incident and immediate preflight

The first production watcher printed `ARMED` at 13:31:37 UTC. The local
process and its shutdown handler disappeared before recording any later
state. OVH recorded only the initial dry-run, with no deletion intent,
retirement, rollback, or pending marker. The legacy policy was still
enabled and had no expiry. LXC history recorded the requested deletion as
version 7. Both owned UFW entries survived. Public HTTP stopped responding
because FRPS withdrew the listener. It did not establish the firewall result.

A harmless control launched through the same terminal execution path with
`nohup` reproduced the failure. The detached child wrote its first marker
and disappeared after the launch invocation ended, before its second marker.
The same control reached its second marker when the launch invocation waited
for the child. The original process has no preserved exit status or signal record. Treat
terminal-owned processes as unsuitable for production supervision.

### Disarm the existing approval separately

With administrator approval, first confirm the old watcher is stopped and
there is no pending transaction. On OVH, take a root-only copy and SHA-256
manifest of the current retirement policy, audit and both UFW rule files.
Record the live IPv4/IPv6 rules, owned comment, FRPS process and SSH
permissions. The expected old owner is
`frp-manager-sync-1c5524e156ed414dbfbd916d504c9e82`. Validate that the active
policy is version 1 for that owner and only `firewall-test` / `20099/tcp`.
If these checks pass, stage the same JSON with just `apply_enabled:false`,
verify the diff, and rename it atomically over the original as root:root,
mode `0600`. Recheck the gate and compare live and persistent UFW state with
the backup. This is a policy operation. It leaves both UFW entries in place.
Stop and escalate any discrepancy or pending transaction. Do not send an
apply command or reuse the old approval.

After the verified backup and operator approval, the gate-only change can
be run in an authorized root session on OVH. The checks below deliberately
refuse any different policy or unresolved operation.

```bash
/usr/bin/python3 - <<'PYCODE'
import json, os, stat, tempfile
from pathlib import Path

path = Path("/etc/frp-manager/frps-firewall-retire.json")
pending = Path("/var/lib/frp-manager-firewall/pending.json")
if os.path.lexists(pending):
    raise SystemExit("Unresolved firewall transaction")
metadata = path.lstat()
if (not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != 0
        or stat.S_IMODE(metadata.st_mode) != 0o600):
    raise SystemExit("Untrusted retirement policy")
policy = json.loads(path.read_text())
expected = (1, "firewall-test", "tcp", 20099, "frp-manager-sync-1c5524e156ed414dbfbd916d504c9e82")
if tuple(policy.get(k) for k in ("version", "tunnel", "protocol", "port", "owner")) != expected:
    raise SystemExit("Different retirement policy")
if policy.get("apply_enabled") is not True:
    raise SystemExit("Policy is already disabled or malformed")
policy["apply_enabled"] = False
with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as handle:
    staged = Path(handle.name)
    json.dump(policy, handle, separators=(",", ":"))
    handle.write("\n")
    handle.flush()
    os.fsync(handle.fileno())
try:
    os.replace(staged, path)
finally:
    staged.unlink(missing_ok=True)
assert json.loads(path.read_text()) == policy
PYCODE
```

Record the before/after policy diff and byte comparison of both UFW files.
Compare the live firewall tables too. A successful disarm preserves the
existing rules and closes only the old approval gate.

The orphaned rule pair and already-deleted tunnel need a separately reviewed
disposition before another rehearsal. A fresh run uses the same port and
test name, an explicitly approved live baseline, and a deletion recorded
inside the new window. The version 7 deletion predates a new approval and
cannot be used as evidence for one.

## Supervised components and authorization

- **Coordinator:** deploy `scripts/watch-firewall-retirement.py` as
  `/usr/local/sbin/frp-manager-retirement-watch` and install
  `deploy/frp-manager-retirement-watch.service` on an administrator-managed
  Linux host with systemd. The dedicated local user/group is
  `frp-retirement`. The unit owns its private runtime state under
  `/var/lib/frp-manager-retirement-watch`. Provision the two pinned SSH
  identities through a separately approved access procedure. They belong
  outside home directories, with private key mode `0600` and read access
  limited to the service identity. Use restricted commands for the
  inspector and the three retirement operations. The panel account keeps
  its existing observer access.
- **LXC:** install the same inspected script at the fixed path above. Its
  `inspect` subcommand runs through the scoped root read path. It reads
  live FRPC configuration and the private SQLite history under the existing
  worker lock without changing either. It requires the immediate next
  successful deletion of the designated proxy, no other config change,
  and a running FRPC service after that change.
- **OVH:** install the reviewed helper and
  `frp-manager-retirement-expire.service` and `.timer`. Enable the expiry
  timer through ordinary administrator approval. The version 2 policy is
  root-owned, mode `0600`, and has a fresh 128-bit approval identifier,
  absolute `issued_at` and `expires_at` UTC Unix seconds, and a maximal
  lifetime of 600 seconds. The helper independently refuses to apply after
  expiry, even if the timer is stopped. The timer disarms expired files
  under the same lock as UFW operations. Legacy policies are rejected by
  the new retirement modes. Verify synchronized clocks across the three
  machines before approval.
- A valid receipt contains the audited deletion time and a current
  verification time. A reconnect or missing socket alone cannot authorize
  deletion. The OVH helper checks the exact tag and ownership audit, active
  FRPS with no matching listener, live IPv4/IPv6 filter entries, and persisted
  UFW state. The preflight also refuses a generated rate-limit footer that
  differs between the live and persisted views. Do not reload UFW to work
  around this guard without approval. The matching lease must be active.
- Systemd restarts a killed watcher. Before dispatch, a restart can resume
  from the approved FRPC baseline or a matching fresh deletion receipt.
  Temporary SSH failure causes a wait bounded by the lease. Once the watcher
  durably records an intent, it never dispatches that approval again.
  After a lost reply or restart it can recognize a completed OVH audit with
  the same plan and approval. A missing, partial or ambiguous result stops
  the service for review.

## Next approved pilot

1. After addressing the orphan, rehearse only `firewall-test / 20099/tcp`.
   Confirm compatible builds and units, available LXC and OVH console access,
   tested SSH command restrictions, active expiry timer, and synchronized
   clocks. Verify the three established `running / Present` states and
   their normal client paths. Back up the FRPC configuration, private history,
   service states, OVH app files, UFW persistent/live rules and audit. Verify
   the digests. Prevent concurrent tunnel or firewall changes during the
   window.
2. Stage the tested helper and services with retirement disabled. Keep the
   addition policy read-only with an empty write scope. Capture the current
   verified baseline via `frp-manager-retirement-watch inspect` on LXC.
   Provision the OVH policy and coordinator config together using the exact
   fresh baseline, owner and approval. A reviewed OVH policy has this shape.

   ```json
   {
     "version": 2,
     "apply_enabled": false,
     "ipv6": true,
     "tunnel": "firewall-test",
     "protocol": "tcp",
     "port": 20099,
     "owner": "<completed transaction owner>",
     "baseline_version": 1,
     "baseline_sha256": "<verified 64-character digest>",
     "approval": "<fresh 32-character hexadecimal ID>",
     "issued_at": 1760000000,
     "expires_at": 1760000180
   }
   ```

   The example values are placeholders. The coordinator file
   `/etc/frp-manager-retirement/watch.json` is root:frp-retirement, mode
   `0640`. It has these exact keys: `lxc`, `lxc_key`, `ovh`, `ovh_key`,
   `known_hosts`, `owner`, `baseline_version`, `baseline_sha256`,
   `approval`, `expires_at`. Use fixed SSH destination strings and absolute
   protected key and known-hosts paths. Publish both files atomically.
3. Run `frp-manager-firewall --retire-dry-run </dev/null` on OVH while
   disabled. Require the exact scope, owner and approval, `listener:frps`,
   `approval_active:false` and `ready:false`. Compare the UFW baselines.
   Inside the approved interruption window enable only the fresh OVH
   retirement policy. Enable and start the coordinator unit with systemd
   within the approved window. Confirm
   `ARMED` in its journal, a current approval, and an active expiry timer
   before Patryk confirms deletion in the panel. Keep all other changes out
   of that window. Do not click after the deadline or on a stale log marker.
4. Accept only if the matching `retired` audit exists with the approved plan,
   no pending marker remains, and two exact owner-tagged entries disappear
   from the live and persistent IPv4/IPv6 rules. Every unrelated rule and SSH
   grant must match the baseline. Verify the test proxy is absent, public
   HTTP is unavailable while the local fixture still answers, and the other
   three tunnels return to `running / Present`. FRPS must retain its PID.
   Verify the OVH approval is disarmed at or after expiry. Document the
   expected FRPC restart, watcher state and SSH outcomes.

## Rollback and uncertain results

On partial removal, the helper restores only the originally tagged entries
and verifies the complete preflight view and live filter lists. It retains
the pending marker if reconciliation cannot be proved. On watchdog failure,
stop the coordinator, validate the OVH wall-clock expiry and disarm the
policy through approved administration. Read `--retire-result`, the audit,
both live rule tables and the pending marker. Preserve the coordinator's
intent record. Do not clear it, retry automatically, reset UFW or manually
substitute for the mechanism. Any FRPC restore is separately approved and
can restart the other proxies again.
