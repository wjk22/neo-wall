# neo-wall

nwall is a terminal firewall for Debian. It manages nftables rules for inbound traffic, port forwarding and IPv4 NAT, and shows listeners, host firewall verdicts, network interfaces and configuration history.

## Build and install

Build with Go 1.25 or newer. The target host needs Debian's `nftables` package and systemd.

```sh
make build
sudo ./nwall install
sudo nwall
```

The installer shows the deployment target and waits for confirmation. It copies one static binary to `/usr/local/bin/nwall`. The first confirmed apply enables Debian's existing `nftables.service` if needed. That service loads `/etc/nftables.conf` at boot and systemd loads nwall's kernel settings from `/etc/sysctl.d`. The binary can be removed while keeping the saved configuration.

## Apply and recover

Use the arrow keys to navigate, Enter to edit or select, and Space to toggle. Apply shows a plain-language preview and opens the nftables diff with D. Changes are active for 60 seconds while they await confirmation. The saved boot files are updated on confirmation. A transient systemd timer restores the previous running rules and affected kernel settings if the session drops or confirmation expires.

A change to the default inbound policy or SSH access requires a fresh authenticated SSH connection. Open that connection after applying, then run `sudo nwall confirm`. The original SSH connection and multiplexed channels on that connection cannot confirm that apply.

`sudo nwall status` prints current state. `nwall open 443`, `nwall nat LAN WAN`, and `nwall ipv6 off|on` use the same preview and rollback mechanism as the screen. `nwall lock` is temporary. `nwall flush` immediately unloads nwall's table, and `nwall init` loads the saved boot config.

The original config is kept byte for byte in `/etc/nwall/history/original`. Restoring a version goes through Apply. The active boot file omits a global flush, including when restoring the original. Apply and flush operate only on `inet nwall`; Docker and fail2ban keep their own tables.

The Ports tab shows what the host firewall can establish from its current rules. Upstream reachability is outside that view. Docker publishing can bypass host input rules. NAT needs a working forwarding policy and refuses to enable when a foreign base chain defaults to dropping the relevant family.

## Tests

```sh
go test ./...
NWALL_TEST_NETNS=1 go test -run TestNamespaceRules -v
```

The namespace check loads the generated rules in a fresh network namespace. Run live apply, rollback and reboot checks on a disposable Debian 13 VM.
