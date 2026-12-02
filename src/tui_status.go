package main

import (
	"fmt"
	"slices"
	"strings"
)

// statusRows is the landing screen: the whole system in one list. Every
// line that belongs to a tab opens it.
func (u *ui) statusRows() []row {
	v := u.view
	var rows []row
	section := ""
	add := func(group, label, value, palette string, tab int) {
		name := ""
		if group != section {
			name, section = group, group
		}
		r := row{ID: "goto", Index: tab, Cells: []cell{{text: name, width: 11, palette: "accent"},
			{text: label, width: 11, palette: "dim"}, {text: value, palette: palette}}}
		if tab < 0 {
			r.ID, r.Info = "", true
		}
		rows = append(rows, r)
	}

	system := v.System.Host
	if v.System.Uptime != "" {
		system += " · up " + v.System.Uptime
	}
	add("System", "Host", system, "", -1)
	add("System", "OS", strings.TrimSuffix(v.System.Debian+" · kernel "+v.System.Kernel, " · kernel "), "", -1)
	add("System", "nwall", buildVersion+" ("+buildHash+")", "", -1)

	for _, family := range []string{"IPv4", "IPv6"} {
		routes := v.Net.defaultRoutes(family)
		switch {
		case family == "IPv6" && !v.IPv6:
			add("Network", family, "off in the kernel", "dim", tabNetwork)
		case len(routes) == 0 && v.Net.Out[family] > 0:
			// No default in the main table, but a policy rule routes it.
			card := v.Net.linkName(v.Net.Out[family])
			address := mainAddress(v.Networks, card, family)
			if address == "" {
				address = "no address"
			}
			add("Network", family, address+" · "+card+" · policy route", "", tabNetwork)
		case len(routes) == 0:
			add("Network", family, "no route out", "warn", tabNetwork)
		default:
			r := routes[0]
			card := v.Net.linkName(r.Index)
			address := mainAddress(v.Networks, card, family)
			if family == "IPv6" && address != "" {
				scope, _, _ := strings.Cut(addressScope(address+"/128"), " (")
				address += " (" + scope + ")"
			}
			if address == "" {
				address = "no address"
			}
			via := "direct"
			if r.Gateway.IsValid() {
				via = "via " + r.Gateway.String()
			}
			add("Network", family, address+" · "+card+" · "+via, "", tabNetwork)
		}
	}
	vpn, palette := v.Net.vpn(v.IPv6), ""
	if v.NetError != "" {
		vpn, palette = v.NetError, "warn"
	} else if vpn == "no VPN" {
		palette = "dim"
	}
	add("Network", "VPN", vpn, palette, tabNetwork)

	firewall, palette := "inactive · no nwall rules loaded", "block"
	switch {
	case v.Locked:
		firewall = "locked until nwall init or reboot"
	case strings.HasPrefix(v.FirewallStatus, "nwall firewall active"):
		firewall, palette = "active · default deny on", "allow"
		if !strings.HasSuffix(v.FirewallStatus, "input drop") {
			firewall, palette = "active · default deny off", "warn"
		}
	}
	add("Protection", "Firewall", firewall, palette, tabFirewall)
	ports, portsPalette, nat, natPalette := u.runningProtection()
	add("Protection", "Open ports", ports, portsPalette, tabFirewall)
	add("Protection", "NAT", nat, natPalette, tabNetwork)
	add("Protection", "IPv6", onOff(v.IPv6), "", tabNetwork)
	if p := v.Pending; p != nil {
		rows = append(rows, row{ID: "pending", Cells: []cell{{text: "", width: 11}, {text: "Apply", width: 11, palette: "dim"},
			{text: fmt.Sprintf("pending · %d s left · Enter to confirm", remaining(p)), palette: "warn"}}})
	}

	s := v.SSH
	if s.Error != "" {
		add("Access", "SSH", s.Error, "warn", tabSSH)
	} else {
		activation := "ssh.service"
		if s.Socket {
			activation = "ssh.socket"
		}
		add("Access", "SSH", sshPortsText(s.Ports)+" · "+activation, "", tabSSH)
		root := s.Root
		if s.RootAdmin != "" {
			root += " · admin via sudo from " + terminalText(s.RootAdmin)
		}
		add("Access", "Root", root, "", tabSSH)
		add("Access", "Users", s.Users+" · Duo "+onOff(s.Duo), "", tabSSH)
		n := 0
		for _, number := range s.Ports {
			n += established(v.Connections, port{"tcp", number})
		}
		word := "connections"
		if n == 1 {
			word = "connection"
		}
		if v.ConnError != "" {
			add("Access", "Connected", "unknown · "+v.ConnError, "warn", tabPorts)
		} else {
			add("Access", "Connected", fmt.Sprintf("%d SSH %s at last refresh", n, word), "", tabPorts)
		}
	}

	fail2ban, fail2banPalette := v.Fail2ban.status()
	add("Neighbours", "fail2ban", fail2ban, fail2banPalette, tabFail2ban)
	docker, palette := "not found", "dim"
	if v.Docker.Error != "" {
		docker, palette = v.Docker.Error, "warn"
	} else if v.Docker.Present {
		published := 0
		for _, g := range groupPorts(v.Ports.Listeners) {
			if slices.ContainsFunc(g.listeners, func(l listener) bool { return l.Published }) {
				published++
			}
		}
		mode := v.Docker.Mode
		if mode == "" {
			mode = "firewall mode undetected"
		}
		docker, palette = fmt.Sprintf("%s · %d published ports", mode, published), ""
	}
	add("Neighbours", "Docker", docker, palette, tabDocker)
	return rows
}

// runningProtection describes the open ports and NAT that actually run.
// When the saved configuration differs, or an apply is pending, it says so.
func (u *ui) runningProtection() (string, string, string, string) {
	v := u.view
	portList := func(ports []string) string {
		if len(ports) == 0 {
			return "none"
		}
		return fmt.Sprintf("%d · %s", len(ports), strings.Join(ports, ", "))
	}
	natText := func(n natPair) string {
		if n == (natPair{}) {
			return "off"
		}
		return n.LAN + " → " + n.WAN
	}
	var saved []string
	savedNAT := natPair{}
	if f := v.Firewall; f != nil {
		for _, p := range f.Ports {
			saved = append(saved, p.String())
		}
		for _, r := range f.Relay {
			if r.Enabled {
				saved = append(saved, r.service().String())
			}
		}
		savedNAT = f.NAT
	}
	// During a pending apply Status shows the rules actually loaded, with a
	// note; the boot file still holds the old configuration until confirmed.
	if u.trying() {
		ports, nat := "none running", "off"
		if v.Running.Loaded {
			ports, nat = portList(v.Running.Ports), natText(v.Running.NAT)
		}
		return ports + " · pending apply", "warn", nat + " · pending apply", "warn"
	}
	run := v.Running
	if !run.Loaded {
		ports, portsPalette := "none running", "dim"
		if n := len(saved); n > 0 {
			word := "ports"
			if n == 1 {
				word = "port"
			}
			ports, portsPalette = fmt.Sprintf("none running · %d %s saved · not loaded (flushed)", n, word), "block"
		}
		nat, natPalette := "off", "dim"
		if savedNAT != (natPair{}) {
			nat, natPalette = "off · "+natText(savedNAT)+" saved · not loaded (flushed)", "block"
		}
		return ports, portsPalette, nat, natPalette
	}
	ports, portsPalette := portList(run.Ports), ""
	if !slices.Equal(slices.Sorted(slices.Values(run.Ports)), slices.Sorted(slices.Values(saved))) {
		ports, portsPalette = ports+" · saved differs: "+strings.TrimPrefix(portList(saved), "0 · "), "warn"
	}
	nat, natPalette := natText(run.NAT), ""
	if run.NAT != savedNAT {
		nat, natPalette = nat+" · saved differs: "+natText(savedNAT), "warn"
	}
	return ports, portsPalette, nat, natPalette
}

type remoteGroup struct {
	remote string
	count  int
	states map[string]int
	owners []string
	mine   bool
}

// connectionRows groups a port's inbound connections by remote address, so
// a busy port stays readable.
func (u *ui) connectionRows(p port) []row {
	label := cell{text: "Connected", width: 12, palette: "dim"}
	if p.Protocol != "tcp" {
		return []row{{Info: true, Cells: []cell{label, {text: "UDP has no connections to list", palette: "dim"}}}}
	}
	if u.view.ConnError != "" {
		return []row{{Info: true, Cells: []cell{label, {text: "unknown · " + u.view.ConnError, palette: "warn"}}}}
	}
	var groups []*remoteGroup
	for _, c := range u.view.Connections {
		if c.Port != p {
			continue
		}
		// The admin's own session gets a line of its own, so it is never
		// hidden inside a busy group from the same address.
		remote := c.Remote.Addr().String()
		ssh := u.login.ssh
		mine := ssh != nil && c.Local == ssh.Local && c.Remote == ssh.Peer
		i := slices.IndexFunc(groups, func(g *remoteGroup) bool { return g.remote == remote && g.mine == mine })
		if i < 0 {
			groups = append(groups, &remoteGroup{remote: remote, states: map[string]int{}, mine: mine})
			i = len(groups) - 1
		}
		g := groups[i]
		g.count++
		g.states[c.State]++
		if c.Owner != "" {
			// One name per program: "sshd-session ×7" reads better than seven PIDs.
			name, _, _ := strings.Cut(c.Owner, " (")
			g.owners = append(g.owners, name)
		}
	}
	if len(groups) == 0 {
		return []row{{Info: true, Cells: []cell{label, {text: "nobody at last refresh", palette: "dim"}}}}
	}
	slices.SortStableFunc(groups, func(a, b *remoteGroup) int {
		if a.mine != b.mine {
			if a.mine {
				return -1
			}
			return 1
		}
		return b.count - a.count
	})
	const limit = 100
	width := 10
	for _, g := range groups {
		width = max(width, min(39, len(g.remote)))
	}
	var rows []row
	for i, g := range groups {
		if i == limit {
			rows = append(rows, row{Info: true, Cells: []cell{{text: "", width: 12},
				{text: fmt.Sprintf("… and %d more addresses", len(groups)-limit), palette: "dim"}}})
			break
		}
		var states []string
		for _, name := range []string{"established", "syn-received", "fin-wait", "close-wait", "last-ack", "closing", "time-wait", "closed"} {
			if n := g.states[name]; n > 0 {
				states = append(states, fmt.Sprintf("%d %s", n, name))
			}
		}
		for name, n := range g.states {
			if strings.HasPrefix(name, "state ") || name == "syn-sent" {
				states = append(states, fmt.Sprintf("%d %s", n, name))
			}
		}
		detail := strings.Join(states, ", ")
		palette := ""
		if g.mine {
			detail, palette = "your session · "+detail, "accent"
		}
		var owners []string
		for _, name := range unique(g.owners) {
			n := 0
			for _, owner := range g.owners {
				if owner == name {
					n++
				}
			}
			if n > 1 {
				name += fmt.Sprintf(" ×%d", n)
			}
			owners = append(owners, name)
		}
		if len(owners) > 0 && !g.mine {
			detail += " · " + strings.Join(owners, ", ")
		}
		name := label
		if i > 0 {
			name.text = ""
		}
		rows = append(rows, row{Info: true, Palette: palette, Cells: []cell{name, {text: g.remote, width: width},
			{text: fmt.Sprint(g.count), width: 4, right: true}, {text: detail}}})
	}
	return rows
}
