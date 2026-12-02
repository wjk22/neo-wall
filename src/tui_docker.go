package main

import (
	"fmt"
	"slices"
	"strings"
)

func (u *ui) dockerContainer(id string) *dockerContainer {
	for i := range u.view.Docker.Containers {
		if u.view.Docker.Containers[i].ID == id {
			return &u.view.Docker.Containers[i]
		}
	}
	return nil
}

func (u *ui) dockerNetwork(id string) *dockerNetwork {
	for i := range u.view.Docker.Networks {
		if u.view.Docker.Networks[i].ID == id {
			return &u.view.Docker.Networks[i]
		}
	}
	return nil
}

func (u *ui) draftRelay(kind string) *relayRule {
	for i := range u.draft.Relay {
		if u.draft.Relay[i].Kind == kind {
			return &u.draft.Relay[i]
		}
	}
	return nil
}

func (u *ui) toggleRelay(kind string) {
	if rule := u.draftRelay(kind); rule != nil {
		rule.Enabled = !rule.Enabled
	}
}

func (u *ui) changeDockerBlock(value string, removeOnly bool) {
	binding, ok := parseDockerBinding(value)
	if !ok {
		return
	}
	if i := slices.Index(u.draft.DockerBlocks, binding); i >= 0 {
		u.draft.DockerBlocks = without(u.draft.DockerBlocks, i)
	} else if !removeOnly {
		u.draft.DockerBlocks = append(u.draft.DockerBlocks, binding)
	}
}

func (u *ui) dockerNetworks(c dockerContainer) []string {
	var names []string
	for _, n := range u.view.Docker.Networks {
		if c.onNetwork(n) {
			line := terminalText(n.Name)
			if subnets := n.subnets(); subnets != "" {
				line += " (" + subnets + ")"
			}
			names = append(names, line)
		}
	}
	for name := range c.NetworkSettings.Networks {
		if !slices.ContainsFunc(u.view.Docker.Networks, func(n dockerNetwork) bool { return n.Name == name }) {
			names = append(names, terminalText(name))
		}
	}
	slices.Sort(names)
	return names
}

func (u *ui) dockerNetworkMembers(n dockerNetwork) []string {
	var names []string
	for _, c := range u.view.Docker.Containers {
		if c.onNetwork(n) {
			names = append(names, c.name())
		}
	}
	return names
}

func (u *ui) dockerMappingText(c dockerContainer, m dockerMapping) (string, bool) {
	relay := u.view.Docker.Relay.publicMapping(c, m)
	warning := m.Host.Addr().IsUnspecified() && !relay
	address := m.String()
	if relay {
		address = fmt.Sprintf("Neo Remote relay · %d · %s", m.Host.Port(), address)
	}
	verdict := "published · may bypass host input"
	switch {
	case m.Host.Addr().IsLoopback():
		verdict = "local only"
	case u.view.Docker.Blocked[m.dockerBinding]:
		verdict = "blocked outside"
		warning = false
	default:
		if proxy, ok := u.view.Docker.ProxyAccess[m.dockerBinding]; ok {
			switch proxy {
			case "Allowed by host firewall":
				verdict = "published · host input allows the Docker proxy"
			case "Blocked":
				verdict = "blocked by host input"
			default:
				verdict = "published · " + strings.ToLower(proxy)
			}
		}
	}
	if u.view.Docker.Blocked[m.dockerBinding] != slices.Contains(u.draft.DockerBlocks, m.dockerBinding) && u.view.Pending == nil {
		verdict += " · change queued"
	}
	if warning {
		address = "⚠ " + address
	}
	return address + " · " + verdict, warning
}

func dockerInfoRow(text string) row { return row{Text: text, Info: true} }

func (u *ui) dockerList() screen {
	v := u.view.Docker
	var rows []row
	if v.Present {
		mode := v.Mode
		if mode == "" {
			mode = "undetected"
		}
		rows = append(rows, dockerInfoRow("Docker firewall mode · "+mode))
	} else if v.Error == "" {
		rows = append(rows, dockerInfoRow("No Docker detected."))
	}
	if v.Error != "" {
		rows = append(rows, row{Text: v.Error, Info: true, Palette: "warn"})
	}
	if v.Relay.Error != "" {
		rows = append(rows, row{Text: v.Relay.Error, Info: true, Palette: "warn"})
	}
	for _, c := range v.Containers {
		parts := []string{c.name()}
		if c.host() {
			parts = append(parts, "host network")
		} else if networks := u.dockerNetworks(c); len(networks) != 0 {
			parts = append(parts, strings.Join(networks, ", "))
		}
		if !c.active() {
			parts = append(parts, terminalText(c.State))
		}
		warning := false
		mappings := c.published()
		for _, m := range mappings {
			line, warn := u.dockerMappingText(c, m)
			parts, warning = append(parts, strings.TrimPrefix(line, "⚠ ")), warning || warn
		}
		for _, l := range c.Listeners {
			parts = append(parts, bindingFor(l).String()+" "+strings.ToLower(l.Access))
		}
		if c.host() && c.active() && len(c.Listeners) == 0 {
			line := "no listening ports"
			if c.DetailError != "" {
				line = "listening ports unavailable"
			}
			parts = append(parts, line)
		}
		r := row{ID: "docker-container", Key: c.ID, Text: strings.Join(parts, " · ")}
		if warning {
			// Warnings stay visible even when the row is clipped by the terminal.
			r.Text, r.Palette = "⚠ "+r.Text, "warn"
		}
		rows = append(rows, r)
	}
	if len(u.draft.Relay) != 0 {
		rows = append(rows, row{Info: true}, dockerInfoRow("Relay firewall entries"))
		for _, rule := range u.draft.Relay {
			rows = append(rows, row{ID: "relay-port", Key: rule.Kind, Text: u.relayEntryText(rule)})
		}
	}
	if len(v.Networks) != 0 {
		rows = append(rows, row{Info: true}, dockerInfoRow("Docker networks"))
		for _, n := range v.Networks {
			text := n.summary()
			if members := u.dockerNetworkMembers(n); len(members) != 0 {
				text += " · " + strings.Join(members, ", ")
			}
			rows = append(rows, row{ID: "docker-network", Key: n.ID, Text: text})
		}
	}
	for _, b := range u.draft.DockerBlocks {
		found := false
		for _, c := range v.Containers {
			found = found || slices.ContainsFunc(c.published(), func(m dockerMapping) bool { return m.dockerBinding == b })
		}
		if !found {
			rows = append(rows, row{ID: "docker-port", Key: b.String(), Text: "Host-port block · " + b.String() + " · no active Docker mapping"})
		}
	}
	return screen{rows: append(rows, u.pendingRows()...), keys: "↑ ↓ Move · Enter Details · " + keysBrowse}
}

func (u *ui) dockerContainerScreen(id, keys string) screen {
	c := u.dockerContainer(id)
	if c == nil {
		return screen{rows: []row{dockerInfoRow("Docker no longer reports this container.")}, keys: keys}
	}
	rows := []row{dockerInfoRow("Container · " + c.name() + " · " + terminalText(c.State))}
	if networks := u.dockerNetworks(*c); len(networks) != 0 {
		rows = append(rows, dockerInfoRow("Networks · "+strings.Join(networks, ", ")))
	}
	if c.host() {
		rows = append(rows, dockerInfoRow("Host networking · listening ports use the host firewall"))
		if c.DetailError != "" {
			rows = append(rows, row{Text: c.DetailError, Info: true, Palette: "warn"})
		} else if len(c.Listeners) == 0 {
			rows = append(rows, dockerInfoRow("No listening ports"))
		}
		for _, l := range c.Listeners {
			rows = append(rows, dockerInfoRow(bindingFor(l).String()+" · "+l.Access), dockerInfoRow("  "+l.Reason))
		}
		if id == u.view.Docker.Relay.ContainerID {
			for _, rule := range u.draft.Relay {
				if rule.Kind == relayPublic || rule.Kind == relayAdmin {
					rows = append(rows, row{ID: "relay-port", Key: rule.Kind, Text: u.relayEntryText(rule)})
				}
			}
		}
	} else if mappings := c.published(); len(mappings) != 0 {
		for _, m := range mappings {
			line, warning := u.dockerMappingText(*c, m)
			line += fmt.Sprintf(" · container %d/%s", m.Target, m.Protocol)
			r := row{ID: "docker-port", Key: c.ID + " " + m.String(), Text: line}
			if warning {
				r.Palette = "warn"
			}
			rows = append(rows, r)
		}
	} else {
		rows = append(rows, dockerInfoRow("No active published ports"))
	}
	return screen{rows: rows, keys: keys}
}

func (u *ui) dockerNetworkScreen(id, keys string) screen {
	n := u.dockerNetwork(id)
	if n == nil {
		return screen{rows: []row{dockerInfoRow("Docker no longer reports this network.")}, keys: keys}
	}
	rows := []row{dockerInfoRow(n.summary())}
	if names := u.dockerNetworkMembers(*n); len(names) != 0 {
		rows = append(rows, dockerInfoRow("Containers"))
		for _, name := range names {
			rows = append(rows, dockerInfoRow("  "+name))
		}
	} else {
		rows = append(rows, dockerInfoRow("No attached containers"))
	}
	return screen{rows: rows, keys: keys}
}

func (u *ui) dockerPortScreen(key, keys string) screen {
	id, value, mapping := strings.Cut(key, " ")
	if !mapping {
		rows := []row{dockerInfoRow("Host-port block · " + key),
			dockerInfoRow("Matches incoming traffic to this host address family, protocol and port.")}
		if binding, ok := parseDockerBinding(key); ok && slices.Contains(u.draft.DockerBlocks, binding) {
			rows = append(rows, row{ID: "docker-remove", Key: key, Text: "Remove outside block"})
		} else {
			rows = append(rows, dockerInfoRow("Outside block removed from the proposal."))
		}
		return screen{rows: rows, keys: keys}
	}
	c := u.dockerContainer(id)
	if c != nil {
		for _, m := range c.published() {
			if m.String() != value {
				continue
			}
			line, _ := u.dockerMappingText(*c, m)
			rows := []row{dockerInfoRow(line), dockerInfoRow(fmt.Sprintf("Container port · %d/%s", m.Target, m.Protocol))}
			blocked := slices.Contains(u.draft.DockerBlocks, m.dockerBinding)
			if m.Host.Addr().IsUnspecified() && (!u.view.Docker.Relay.publicMapping(*c, m) || blocked) {
				action := "Block outside connections"
				if blocked {
					action = "Remove outside block"
				}
				hint := fmt.Sprintf("  - %q", fmt.Sprintf("127.0.0.1:%d:%d/%s", m.Host.Port(), m.Target, m.Protocol))
				rows = append(rows, row{ID: "docker-toggle", Key: value, Text: action},
					row{Info: true}, dockerInfoRow("To bind the service to IPv4 loopback, replace its Compose ports entry with"),
					dockerInfoRow("ports:"), dockerInfoRow(hint))
			}
			return screen{rows: rows, keys: keys}
		}
	}
	return screen{rows: []row{dockerInfoRow("Docker no longer reports this port binding.")}, keys: keys}
}

func (u *ui) relayEntryText(rule relayRule) string {
	line := rule.name()
	if rule.Kind != relayPublic {
		line += " · " + rule.service().String()
	}
	line += " · " + onOff(rule.Enabled)
	if live := u.live(); u.view.Pending == nil && (live == nil || !slices.Contains(live.Relay, rule)) {
		line += " · change queued"
	}
	return line
}

func (u *ui) relayPortScreen(kind, keys string) screen {
	r := u.draftRelay(kind)
	if r == nil {
		return screen{rows: []row{dockerInfoRow("This relay firewall entry is no longer configured.")}, keys: keys}
	}
	action := "Open " + r.service().String()
	if r.Enabled {
		action = "Close " + r.service().String()
	}
	rows := []row{dockerInfoRow(u.relayEntryText(*r)), {ID: "relay-toggle", Key: kind, Text: action}}
	if r.Kind == relayPublic {
		rows = append(rows, dockerInfoRow("Closing this port disconnects agents and viewers."))
	}
	return screen{rows: rows, keys: keys}
}
