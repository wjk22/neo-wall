package main

import (
	"fmt"
	"net"
	"os"
	"strings"
)

type nicView struct {
	Name, State string
	Addresses   []string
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
	v.History, err = historyList()
	if err != nil {
		return v, err
	}
	v.Pending, err = currentPending()
	return v, err
}

func (n nicView) String() string {
	addresses := strings.Join(n.Addresses, ", ")
	if addresses == "" {
		addresses = "no addresses"
	}
	return fmt.Sprintf("%s · %s · %s", terminalText(n.Name), n.State, addresses)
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
