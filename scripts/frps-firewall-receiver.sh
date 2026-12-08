#!/bin/sh
# Install as a root-owned forced SSH command. Sudo permits only this fixed receiver.
set -eu
[ "${SSH_ORIGINAL_COMMAND:-}" = '/usr/local/sbin/frp-manager-firewall-reconcile receiver' ] || exit 126
exec /usr/bin/sudo -n /usr/local/sbin/frp-manager-firewall-reconcile receiver
