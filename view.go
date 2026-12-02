package main

import (
	"encoding/json"
	"fmt"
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
	IPv6, Forwarding     bool
	Ports                portView
	SSH                  sshView
	Networks             []nicView
	History              []historyEntry
	Pending              *pending
	Locked               bool
	RouteError           string
}

func inspect() (snapshot, error) {
	var v snapshot
	host, _ := os.Hostname()
	v.Host = "nwall · " + terminalText(host)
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
	v.Ports, err = inspectPorts(items)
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
	routes, err := defaultRoutes()
	if err != nil {
		v.RouteError = "Routes could not be read: " + displayError(err)
	}
	for i := range v.Networks {
		v.Networks[i].Routes = routes[v.Networks[i].Name]
	}
	v.History, err = historyList()
	if err != nil {
		return v, err
	}
	v.Pending, err = currentPending()
	return v, err
}

// defaultRoutes lists each card's default routes as "IPv4 · via 192.0.2.1 · DHCP".
// It only reads them; nwall does not change routes.
func defaultRoutes() (map[string][]string, error) {
	routes := map[string][]string{}
	for _, family := range [][2]string{{"-4", "IPv4"}, {"-6", "IPv6"}} {
		out, err := run(nil, "ip", "-j", family[0], "route", "show", "default")
		if err != nil {
			return routes, err
		}
		var found []struct {
			Gateway, Dev, Protocol string
			Metric                 int
		}
		if err := json.Unmarshal(out, &found); err != nil {
			return routes, err
		}
		for _, r := range found {
			via := "direct"
			if r.Gateway != "" {
				via = "via " + terminalText(r.Gateway)
			}
			line := fmt.Sprintf("%s · %s · %s", family[1], via, routeOrigin(r.Protocol))
			if r.Metric != 0 {
				line += fmt.Sprintf(" · metric %d", r.Metric)
			}
			routes[r.Dev] = append(routes[r.Dev], line)
		}
	}
	return routes, nil
}

// routeOrigin names how a route was added. ip leaves the protocol out for
// "boot", which ifupdown and manual configuration use.
func routeOrigin(protocol string) string {
	switch protocol {
	case "", "boot", "static":
		return "static"
	case "dhcp":
		return "DHCP"
	case "ra":
		return "router advertisement"
	case "kernel":
		return "kernel"
	}
	return terminalText(protocol)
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
		return "this host"
	case addr.IsLinkLocalUnicast():
		return "this link"
	case addr.IsPrivate(), carrierNAT.Contains(addr):
		return "local network"
	case addr.IsGlobalUnicast():
		return "global"
	}
	return "other"
}

// addressSummary lists global and local network addresses first.
func addressSummary(addresses []string) string {
	if len(addresses) == 0 {
		return "no addresses"
	}
	ordered := []string{}
	for _, scope := range []string{"global", "local network", "this host", "other", "", "this link"} {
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
