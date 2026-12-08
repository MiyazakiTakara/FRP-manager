# Scoped firewall synchronization pilot

The pilot uses the existing FRPC tunnel `firewall-test`, TCP `20099`, with
HTTP target `192.168.1.159:18080`. The acceptable public reply contains
`FRP firewall test OK`. Run the OVH procedure through the approved admin
account and keep the existing panel SSH permissions. The panel remains an
observer.

## Policy and approval

Policy version 2 separates observed `ports` from the writable subset
`write_ports`. The root-only global `apply_enabled` flag independently gates
execution. Version 1 keeps its existing behavior. A writable endpoint must
also be observed. An observed-only endpoint can have a Missing or Review
required state without entering the plan.

For this pilot use `ipv6:true`, keep observing `8050/udp`, `20001/tcp` and
`25565/tcp`, and add `20099/tcp` to observation. Use
`[{"protocol":"tcp","port":20099}]` as the entire write scope. Stage it
with `apply_enabled:false`. A public allowance covers both UFW families on
this host. Verify both rule entries while testing HTTP over the public IPv4
endpoint. Start with a root-only policy and ensure the audit and lock
directory is root-owned, mode `0700`.

1. Verify the pinned exporter path from LXC, FRPC registration, exact target
   HTTP response, UFW status and FRPS listener for `20099/tcp`. Confirm that
   there is currently no matching allowance or conflict. Compare the three
   established tunnel states and take the backups in the
   [main firewall runbook](frps-firewall.md).
2. Run `frp-manager-firewall --dry-run` with apply disabled. Proceed only if
   `problems` is empty, both `write_scope` and `add` are exactly
   `["20099/tcp"]`, and the saved firewall baseline still matches.
3. In the approved window, enable apply for the same scope and repeat the
   dry-run. Record its SHA-256 plan and the approval. Launch one local
   reconciliation with `frp-manager-firewall --apply REVIEWED_SHA256`, using
   the existing root administration path. Keep the approved plan, process
   result, and `/var/lib/frp-manager-firewall/audit.jsonl`. A one-shot run
   needs no persistent timer. Close the write gate and empty `write_ports`
   on success or failure.
4. Verify the HTTPS panel and its authenticated tunnel view, the public HTTP
   marker, and the original tunnels. Compare the live IPv4/IPv6 rules and
   the persistent UFW table to the saved copies with the two intended
   `20099/tcp` entries accounted for. Verify the unchanged FRP service PIDs
   and SSH grants. On failure follow the rollback section of the main
   runbook and retain any pending transaction for administrator review.

## Manual cleanup after the pilot

For the separately authorized automatic closure trial, use the
[one-port retirement procedure](frps-firewall-retirement.md). Its failure
path stops for review instead of substituting a manual deletion.

Keep `apply_enabled:false` and `write_ports:[]`. During an approved window,
retire only the test allowance by taking the exact generated comment from
the audited `add_intent` event, matching it to both UFW rows, then running the
ordinary UFW exact-comment deletion on OVH.

```bash
ufw status verbose
ufw delete allow in 20099/tcp comment 'EXACT_COMMENT_FROM_THE_AUDIT'
ufw status verbose
```

Compare the remaining live and persisted UFW state with the backup and
confirm that public HTTP on the test port is closed. Remove `firewall-test`
through the panel only when separately authorized. The existing worker may
restart FRPC on deletion, so do that during a window that tolerates a brief
reconnect. Remove the test endpoint from the policy's observation list,
and stop the test HTTP fixture only if its owner approves. Verify the three
original tunnels again. Preserve the audit record, plan, commit, and backup
location. The reconciler does not prune successful rules when policy
entries are removed.
