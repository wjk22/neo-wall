package main

import (
	"net"
	"net/netip"
	"os"
	"strings"
)

type nicView struct {
	Name, State string
	Addresses   []string
	Routes      []string
}

type snapshot struct {
	Host, FirewallStatus string
	Firewall             *firewall
	Proxmox              *proxmoxView
	PBS                  bool
	IPv6, Forwarding     bool
	Ports                portView
	Docker               dockerView
	SSH                  sshView
	Fail2ban             fail2banView
	Networks             []nicView
	History              []historyEntry
	Pending              *pending
	Locked               bool
	Running              running
	System               systemInfo
	Net                  netState
	NetError             string
	Connections          []connection
	ConnError            string
}

// liveFirewall returns the firewall under trial or the saved one. The boot
// file only changes on confirmation.
func (v snapshot) liveFirewall() *firewall {
	if v.Pending != nil && !v.Pending.KeepFirewall {
		after := v.Pending.After[configPath]
		if !after.Present {
			return nil
		}
		if _, f, _, err := splitConfig(after.Data); err == nil {
			return f
		}
	}
	return v.Firewall
}

func inspect() (snapshot, error) {
	var v snapshot
	host, _ := os.Hostname()
	v.Host = "nwall · " + terminalText(host)
	v.PBS = packageInstalled("proxmox-backup-server")
	cfg, err := readFile(configPath)
	if err != nil {
		return v, err
	}
	_, v.Firewall, _, err = splitConfig(cfg.Data)
	if err != nil {
		return v, err
	}
	tuning, err := readTuning()
	if err != nil {
		return v, err
	}
	v.IPv6 = tuning[ipv6Conf+"default"+ipv6Disable] != "1"
	v.Forwarding = tuning[ipForward] == "1"
	items, err := nftRules()
	if err != nil {
		return v, err
	}
	v.Running = readRunning(items)
	v.FirewallStatus = "nwall firewall inactive"
	for _, item := range items {
		if c := item.Chain; c != nil && c.Family == "inet" && c.Table == "nwall" {
			switch c.Name {
			case "input":
				v.FirewallStatus = "nwall firewall active · input " + c.Policy
			case "lock_ingress":
				v.Locked = true
			}
		}
	}
	if v.Locked {
		v.FirewallStatus = "Firewall locked until init or reboot"
	}
	v.Docker = inspectDocker(items)
	v.Ports, err = inspectPorts(items, &v.Docker)
	if err != nil {
		return v, err
	}
	nics, err := net.Interfaces()
	if err != nil {
		return v, err
	}
	for _, nic := range nics {
		addresses, err := nic.Addrs()
		if err != nil {
			return v, err
		}
		row := nicView{Name: nic.Name, State: "down"}
		if nic.Flags&net.FlagUp != 0 {
			row.State = "up"
		}
		if status, err := os.ReadFile("/sys/class/net/" + nic.Name + "/operstate"); err == nil {
			value := strings.TrimSpace(string(status))
			if value != "unknown" {
				row.State = value
			}
		}
		for _, addr := range addresses {
			row.Addresses = append(row.Addresses, addr.String())
		}
		v.Networks = append(v.Networks, row)
	}
	v.System = inspectSystem()
	v.Net, err = readNetState()
	if err != nil {
		v.NetError = "Routes could not be read: " + displayError(err)
	}
	routes := v.Net.cardRoutes()
	for i := range v.Networks {
		v.Networks[i].Routes = routes[v.Networks[i].Name]
	}
	v.Connections, err = inspectConnections(v.Ports.Listeners)
	if err != nil {
		v.ConnError = "Connections could not be read: " + displayError(err)
	}
	v.History, err = historyList()
	if err != nil {
		return v, err
	}
	v.Pending, err = currentPending()
	return v, err
}

var carrierNAT = netip.MustParsePrefix("100.64.0.0/10")

// addressScope names where an interface address is reachable from.
func addressScope(cidr string) string {
	prefix, err := netip.ParsePrefix(cidr)
	if err != nil {
		return ""
	}
	addr := prefix.Addr()
	switch {
	case addr.IsLoopback():
		return "this host only"
	case addr.IsLinkLocalUnicast():
		return "this link only"
	case addr.IsPrivate(), carrierNAT.Contains(addr):
		return "local network only"
	case addr.IsGlobalUnicast():
		return "global (public address)"
	}
	return "other"
}

// addressSummary lists global and local network addresses first.
func addressSummary(addresses []string) string {
	if len(addresses) == 0 {
		return "no addresses"
	}
	ordered := []string{}
	for _, scope := range []string{"global (public address)", "local network only", "this host only", "other", "", "this link only"} {
		for _, address := range addresses {
			if addressScope(address) == scope {
				ordered = append(ordered, address)
			}
		}
	}
	return strings.Join(ordered, ", ")
}

func remaining(p *pending) int64 {
	now, err := bootClock()
	if err != nil || now >= p.Deadline {
		return 0
	}
	return (p.Deadline - now + 999_999_999) / 1_000_000_000
}

func onOff(value bool) string {
	if value {
		return "on"
	}
	return "off"
}
