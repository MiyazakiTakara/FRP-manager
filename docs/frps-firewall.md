# OVH FRPS firewall policy and operator runbook

For the observation-only release, follow the [read-only LXC and OVH rollout](frps-firewall-read-only.md). For a single-port write trial, follow the
[scoped pilot procedure](frps-firewall-pilot.md).

## Current tunnel operations

FRP Manager on the LXC queues create, edit, delete and history restore through
same-origin, CSRF-protected requests from the `frp-admin` role. Root-owned
enable markers govern writes, edit/delete and restores. The root FRPC worker
serializes requests with a lock, checks the current TOML and history baseline,
validates name and protocol/port conflicts and checks the optional local
`allowed-ports.json` mirror. It verifies candidate TOML, takes a private backup,
restarts FRPC, checks the desired proxy state and verifies previously running
proxies. On failure it restores the prior FRPC file and checks service state.
The worker records operation outcomes and successful config history separately.

FRPS `allowPorts` controls which ports FRPS may register. The LXC mirror has
TCP and UDP ranges for preflight of FRPC edits. Neither policy represents UFW.
The panel's **Proxy status** comes from FRPC. **OVH UFW rule** comes from the
existing read-only SSH security exporter. The API reports it as
`firewall_state` in `GET /api/health/tunnels`. The same response reports
`public_reachability: "not_checked"`. External client checks belong in the
operator's rollout record.

| UFW state | Meaning |
| --- | --- |
| Present | One exact public inbound allowance per configured address family for the protocol and port. Includes manually added rules. |
| Missing | No overlapping inbound UFW user rule in the supported table. |
| Review required | A duplicate, range, deny/limit, restricted allowance, single-family mismatch or ambiguous rule overlaps the endpoint. |
| Unknown | Port outside the firewall policy, missing/older exporter, unsupported UFW state, or unavailable result. |

UFW state describes its user rule table. Verify upstream OVH filtering,
IPv4/IPv6 paths, routing, and the application response separately. The manually
opened endpoints reported by the operator are Minecraft `25565/tcp` and
downloads `20001/tcp`. Confirm the families and scope of those manual rules in
the read-only stage. They are observation candidates and need no new rules if
the existing allowances match the policy.

## Permission and exposure model

- FRPC tunnel writes and OVH firewall changes are independent. There is no
  cross-host transaction, SSH write command, web action, timer or queue for UFW.
- The OVH helper uses fixed root-owned local binaries and paths. The
  `frpmanager` SSH account may execute only the existing read-only exporters
  permitted by its forced-command dispatcher and sudo rules. For metrics and
  security checks the installer restricts sudo to the named program with zero
  arguments. The security exporter invokes the firewall helper in fixed
  `--status` mode and returns only policy-listed protocol, port and UFW state.
- The OVH administrator runs `--dry-run` and `--apply` locally through the
  existing administrator access path. Keep the helper and its parent paths
  root-owned and non-writable by service users. Grant the SSH and LXC service
  accounts no sudo rule for the firewall helper, UFW, a shell, or an interpreter.
  Preserve strict SSH host-key checking, forced commands, and forwarding and
  PTY restrictions. Review existing effective privileges with
  `sudo -l -U frpmanager`. Account-level restrictions and the existing dispatcher
  are host configuration and must be checked during rollout.
- The root policy authorizes up to 32 individual TCP/UDP endpoints. A managed
  rule allows ingress from all sources to that port on all host addresses in
  the policy's supported families. Use a manual administrator change for
  source/interface restrictions, shared ports or other complex rules.
- Reconciliation adds missing approved rules. Existing allowances stay
  under their original ownership. Removing an entry or disabling apply
  prevents future additions. An administrator decommissions existing rules
  explicitly after checking port ownership and other consumers.

## Stage 0 — Compatibility and approval

All commands below are for a later approved rollout. Record the target OS, FRPS
version, UFW package version and iptables backend. Rehearse on an isolated VM
with the same versions. Production UFW and its backend still need confirmation.
Reserve disposable TCP and UDP proxies for the rehearsal and confirm
`status verbose`, new-rule messages, exact-comment deletion and rollback.

The repository integration suite is `python3 tests/integration/ufw_guest.py`.
Run it only as root in a fresh disposable QEMU guest with UFW, iptables,
iproute2 and Python installed, no virtual NIC (`-nic none`), and the kernel
boot marker `frp_ufw_disposable=1`. Copy the checkout into the guest before
boot. The suite creates its own client network over a veth pair and uses
synthetic listeners with an in-process FRPS PID fixture. The local rehearsal passed all four cases with UFW package
`0.36.2-9build1` and iptables `1.8.11` (`nf_tables`). It verified TCP and
UDP traffic over IPv4 and checked the installed allowances in both IPv4 and
IPv6 chains. For the target rehearsal, also exercise the real `frps.service`
PID and read-only SSH path.

## Stage 1 — Backup and observation

1. On OVH, confirm that `frps.service` uses the reviewed `/etc/frp/frps.toml`,
   is in the host network namespace and has loaded the current configuration.
   Inspect FRPS `allowPorts` and its own listeners. Check that the selected
   ports belong to the intended FRPS proxies. Review the live UFW user chains,
   custom before/after rules, other firewall managers and OVH network rules.
   The helper checks the FRPS main PID and a non-loopback listener for new
   allowances. That check identifies a process and port, so the administrator
   must verify which proxy owns it and confirm the intended public exposure.
2. Keep out-of-band console access available. Record a private baseline in a
   root session before installing or applying anything. Preserve existing
   files at the installer destinations, the two sudoers drop-ins and any
   existing policy. Keep the baseline on the host or in approved protected
   storage.

   ```sh
   umask 077
   snapshot=$(mktemp -d /root/frps-firewall.XXXXXXXX)
   /usr/sbin/ufw status verbose > "$snapshot/ufw-verbose.txt"
   /usr/sbin/ufw status numbered > "$snapshot/ufw-numbered.txt"
   /usr/sbin/ufw show raw > "$snapshot/ufw-raw.txt"
   cp -a --parents /etc/ufw /etc/default/ufw "$snapshot/"
   for file in /usr/local/sbin/frp-manager-{metrics,security-check,backup-config,firewall} \
       /etc/sudoers.d/frp-manager-{metrics,security-check} /etc/frp-manager/frps-firewall.json; do
     if [ -e "$file" ]; then
       cp -a --parents "$file" "$snapshot/"
     else
       printf '%s\n' "$file" >> "$snapshot/absent.txt"
     fi
   done
   (cd "$snapshot" && find . -type f ! -name SHA256SUMS -print0 \
       | sort -z | xargs -0 sha256sum > SHA256SUMS)
   (cd "$snapshot" && sha256sum -c SHA256SUMS)
   ```

   On the LXC, separately back up the installed `app.py` and `sso_app.py`
   together, record file owners/modes and the running release, and retain the
   prior reviewed app release for rollback. The backup commands above use Bash.

3. From the approved checkout on OVH, install the opt-in helper and the
   existing read-only exporters. The installer configures no systemd unit or
   firewall rule. Inspect it and confirm the expected binaries
   `/usr/sbin/ufw`, `/usr/bin/ss`, `/usr/bin/systemctl` and Python 3.11+.

   ```sh
   bash -n scripts/install-control-center-v2-ovh.sh
   bash scripts/install-control-center-v2-ovh.sh --with-firewall
   visudo -c
   sudo -l -U frpmanager
   ```

4. Prepare `/etc/frp-manager/frps-firewall.json` as root:root, mode
   `0600`, under a root-owned, non-group/world-writable directory. Start with
   this observation-only policy and add only verified protocol/port pairs.
   Each entry has the shape `{"protocol":"tcp","port":24001}`, where the
   port is an example. Set `ipv6` to match UFW's reviewed `IPV6=yes/no`
   setting. With `ipv6:false`, verify the host's IPv6 exposure independently.
   Use a staging file in the same directory and an atomic rename.

   ```json
   {"version":1,"apply_enabled":false,"ipv6":true,"ports":[]}
   ```

5. Check the observer locally and via the existing pinned, restricted SSH
   integration. As the restricted identity, verify that the security
   exporter accepts zero arguments and that the firewall helper and UFW are
   denied by its effective sudo policy. Do this in the rehearsal environment
   before accepting the host configuration. Deploy the reviewed `app.py` and
   `sso_app.py` together through the normal approved LXC release procedure,
   which may restart FRP Manager. Confirm the dashboard shows proxy and UFW
   data independently, including with the exporter unavailable.

   ```sh
   /usr/local/sbin/frp-manager-firewall --status
   /usr/local/sbin/frp-manager-security-check
   /usr/sbin/ufw status verbose > "$snapshot/ufw-read-only.txt"
   diff -u "$snapshot/ufw-verbose.txt" "$snapshot/ufw-read-only.txt"
   cmp "$snapshot/etc/ufw/user.rules" /etc/ufw/user.rules
   cmp "$snapshot/etc/ufw/user6.rules" /etc/ufw/user6.rules
   ```

   Require an unchanged rule table and persistent files. Confirm the
   `25565/tcp` and `20001/tcp` statuses for the documented manual scopes.
   In staging, interrupt the read-only SSH path and confirm those UFW cells
   become Unknown while the local FRPC state remains available.

## Stage 2 — Approved apply

1. Stop concurrent firewall/config writers for the change window, including
   configuration management and manual administrators. Review an initial
   dry-run. An empty `problems` list means checks passed. An empty `add`
   list means the approved rules already exist and no apply is needed. A
   nonzero exit means stop and investigate. The dry-run writes an audit
   entry and calls UFW with its `--dry-run` option.

   ```sh
   /usr/local/sbin/frp-manager-firewall --dry-run
   ```

2. For an approved addition, enable `apply_enabled` in the root policy
   and repeat the dry-run. Record the new plan hash and listed additions
   with the change approval. Run apply in the same window and verify the
   resulting rules and application reachability from the intended client
   networks. Use a TCP connect for TCP and a protocol-specific response for UDP.
   Return `apply_enabled` to `false` when done. An unexpected addition,
   changed baseline, failed read-back, pending transaction or failed client
   check is a stop condition. Use the recovery steps below before any retry.

   ```sh
   /usr/local/sbin/frp-manager-firewall --dry-run
   /usr/local/sbin/frp-manager-firewall --apply REVIEWED_SHA256
   /usr/local/sbin/frp-manager-firewall --status
   /usr/sbin/ufw status verbose
   ```

   Apply recomputes the approved plan, validates the FRPS policy and reserved
   ports, and checks for existing overlapping UFW rules or non-FRPS listeners.
   Missing rules must have a live FRPS listener. Subsequent runs with the
   same policy report the verified allowances with no additions.

## Audit, recovery and rollback

- Review `/var/lib/frp-manager-firewall/audit.jsonl`. Its root-only records
  identify the time, actor UID, optional sudo UID, transaction, plan, exact
  approved endpoints, change intents and operation outcomes. Use the sudo
  audit record for authoritative sudo identity. Archive logs in accordance
  with the host's retention policy.
- During an apply the helper serializes its own invocations and writes
  `/var/lib/frp-manager-firewall/pending.json` before the first change. It
  checks the policy, FRPS process and UFW table between changes and rolls
  back only exact allowances tagged by the current invocation. The rollback
  verifies the remaining rules against the pre-change baseline.
- After `Rollback incomplete`, a process crash, or a stale `pending.json`,
  keep writes disabled. From the console, inspect the audit and pending file
  together with `ufw status verbose` and the saved baseline. For each
  confirmed unwanted addition, delete the exact spec with its full generated
  comment copied from the audit and verified against UFW. The following
  placeholders are for an administrator to replace after review.

  ```sh
  /usr/sbin/ufw delete allow in PORT/PROTOCOL comment 'EXACT_TRANSACTION_COMMENT'
  /usr/sbin/ufw status verbose
  ```

  Verify both address families, management access, the post-change live
  chains (`ufw show raw`), and unrelated rules against the baseline. Archive
  `pending.json` out of the state directory only after reconciling and
  documenting the outcome. The same targeted procedure retires a previously
  successful helper-owned allowance. A manual rule needs its own change
  approval and review.
- For code rollback, set `apply_enabled` to `false` and verify the backup
  manifest. Restore the LXC modules together through the approved app rollback
  and confirm the FRPC dashboard loads. On OVH, stage the saved sudoers files,
  validate them with `visudo -cf`, restore the prior exporters and sudoers files
  with their recorded ownership and mode, and run `visudo -c`. Remove only
  helper or policy files introduced in this rollout, as recorded in
  `absent.txt`, after resolving or archiving any pending transaction. Recheck
  the restricted SSH exporters and compare UFW state to the saved baseline.
  Use the targeted rule procedure above for firewall rollback.
- UFW commands are sequential. The tool's lock covers its own invocations.
  Rechecks narrow the race with other root writers, so the maintenance window
  must exclude them. UFW can update a matching rule if another writer creates
  it in the interval before an add. Subsequent readback detects table drift
  and retains the pending record for recovery. A process kill or loss of
  access can require console recovery. UFW may rebuild its user chains while
  deleting a rule. The helper does not reset or restore the complete firewall.
