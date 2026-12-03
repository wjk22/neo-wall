# neo-wall

nwall is a terminal firewall for Debian. It manages nftables rules for inbound traffic, port forwarding and IPv4 NAT, and shows listeners, host firewall verdicts, network interfaces and configuration history.

## Build and install

Build with Go 1.25 or newer. The target host needs Debian's `nftables` and `iproute2` packages and systemd.

```sh
make build
sudo ./nwall install
sudo nwall
```

The installer shows the deployment target and waits for confirmation. It copies one static binary to `/usr/local/bin/nwall`. The first confirmed apply enables Debian's existing `nftables.service` if needed. That service loads `/etc/nftables.conf` at boot and systemd loads nwall's kernel settings from `/etc/sysctl.d`. The binary can be removed while keeping the saved configuration.

## Apply and recover

nwall opens on Status, one overview of the system, network, protection, access and neighbouring services; each line opens its tab. Every tab is a list. ↑ ↓ move, Enter or → opens the selected line, and Esc or ← goes back one level. ← in a list moves up to the tab bar, where ← → change tabs; Shift+← → or Tab and Shift+Tab switch tabs from anywhere. Enter changes a line; → only opens and Esc never changes anything. Space and the letter keys are shortcuts. The top bar shows where you are and, in bold, how many changes are not applied yet. v opens the change preview from any tab and level, and a applies it from there; the Apply line does the same with Enter. The preview is in plain language, with the nftables diff one more Enter away or d. Changes are active for 60 seconds while they await confirmation. The saved boot files are updated on confirmation. A transient systemd timer restores the previous running rules and affected kernel settings if the session drops or confirmation expires.

When you start an apply over SSH, a change to the default inbound policy or SSH access requires a fresh authenticated connection from a non-loopback address. Open that connection after applying, then run `sudo nwall confirm`. This also applies inside tmux or screen when logind identifies the login session as remote. From the console or a Neo Remote shell you can confirm locally, and nwall reports that SSH was not tested.

`sudo nwall status` prints current state. `nwall open 443`, `nwall nat LAN WAN`, and `nwall ipv6 off|on` use the same preview and rollback mechanism as the screen. IPv6 stays on if a static global IPv6 address is present. `nwall lock` temporarily blocks inbound connections to the host, preserves established connections to SSH listening ports, and keeps the loaded NAT and forwarding rules in place. `nwall flush` unloads nwall's table, and `nwall init` reloads the managed block.

History keeps the original boot file in `/etc/nwall/history/original`. Restoring it puts those exact bytes back and removes the live nwall table. Other versions can be restored when their non-nwall firewall content matches the current file. The managed block's begin marker stores a SHA-256 digest so nwall can detect manual edits.

The Ports tab shows what the host firewall can establish from its current rules. Upstream reachability is outside that view. Docker publishing can bypass host input rules. Port forwards require NAT and an IPv4 destination. An open port, SSH listener or Docker published port cannot also be forwarded. NAT refuses to enable while a foreign IPv4 forward chain defaults to dropping traffic.

In the Firewall tab, enter a forward as `3389/tcp 192.168.1.20:3389 Maverick RDP`. Names are case-insensitively unique and may contain up to 40 characters from `A–Z`, `a–z`, `0–9`, spaces, `-`, `_` and `.`. An unnamed forward uses its destination as its display name. Existing forwards stay enabled when loaded. Space stages an on/off change, and the forward's Enter menu lets you edit or remove it. An off forward keeps its listen port reserved and stops accepting new forwarded connections.

Use `sudo nwall forward "Maverick RDP" off` or `sudo nwall forward 3389/tcp on` for the same preview, confirmation and 60-second rollback from the command line. `nwall status` shows each forward and its state.

## SSH

The SSH tab shows the listening ports, activation mode, login policy, and conflicting sshd settings with their file paths. Select a row to preview one change. Port moves keep both listeners available during the trial. Confirm from a new non-loopback SSH login on the new port within 60 seconds, even if you started the change from the console. A reboot during an SSH trial restores the previous SSH files before sshd starts.

The root keys-only switch requires an authorized root key or a non-root admin running nwall via sudo. Duo setup applies the same check if root SSH is enabled. Duo keeps root SSH disabled if it is already disabled and disables it if root lacks an authorized key. The all-user keys-only switch checks for an authorized key for the current user. When Duo is on, any allowed root login requires a key and Duo. Non-root users use password + Duo or key + Duo according to the all-user switch. Turning Duo on requires a fresh login that passed Duo, including when started from the console.

nwall installs the Duo Unix package from Cisco's signed Debian repository when needed. Enter the test or deployment integration details in the SSH tab. Credentials are in root-only files under `/etc/nwall/duo`. History stores a reference to those files so it can restore a version with Duo. Turning off Duo restores the prior SSH PAM file byte for byte.

## Fail2ban

The fail2ban tab shows jails, their log sources and rules, and current bans. Open a jail to see which files set its options, then open a banned address to see its times and the log lines Fail2ban recorded for it. Space queues a jail toggle for the change preview. **u** unbans the selected address immediately.

The installation option enables the sshd jail with the systemd journal and nftables. nwall uses `/etc/fail2ban/jail.d/nwall.local` for its settings and updates the jail's ports with SSH port moves. A rollback or History restore restores the saved contents, permissions and presence of the drop-in. A return to the pre-install state also stops and disables fail2ban. The Debian package stays installed.

## Docker and Neo Remote

The Docker tab shows the firewall backend, containers, networks and subnets, and the bind addresses of published ports. Host-network containers show their listeners and the host firewall verdict. Open a warned binding to queue a block or see the Compose syntax for binding it to loopback. A block matches inbound traffic to the host address family, protocol and port before Docker redirects it. It goes through the normal preview, confirmation and rollback flow. A block that conflicts with a host allowance, relay entry, IPv4 forward or SSH port must be removed explicitly. Direct connections between containers and connections from the Docker host still work.

Firewall proposals include the configured public TCP port of a host-network Neo Remote relay, its HTTPS admin port in IP-only mode, and HTTP/HTTPS for its host-network Caddy service when used. These defaults also apply when planning a CLI change or an SSH port move. v previews those openings and a applies them. Space toggles a named entry in Firewall. Closing the public port cuts off agents and viewers. A bridged relay's public port appears as an intentional publication in the Docker tab.

## Tests

```sh
go test ./...
NWALL_TEST_NETNS=1 go test -run 'Test(NamespaceRules|InlineRollbackStopsTimer|RootSSHChangesRequireKeyOrSudo)' -v ./src
```

The namespace checks exercise nftables, rollback and SSH planning in isolated environments. Run live apply, rollback and reboot checks on a disposable Debian 13 VM.
