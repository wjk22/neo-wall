package main

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	tea "charm.land/bubbletea/v2"
)

var pveTabs = []int{tabStatus, tabFirewall, tabSSH, tabFail2ban, tabHistory}

func (u *ui) proxmoxScreen() screen {
	v := u.view.Proxmox
	s := screen{keys: "↑ ↓ Move · Enter Details · " + keysBrowse}
	if u.tab == tabStatus {
		s.rows = []row{
			{Text: v.modeLine(), Info: true},
			{Text: u.view.Host, Info: true},
			{Text: "nwall " + buildVersion + " (" + buildHash + ")", Info: true},
			{ID: "goto", Index: tabFirewall, Text: "Firewall"},
			{ID: "goto", Index: tabSSH, Text: "SSH"},
			{ID: "goto", Index: tabFail2ban, Text: "Fail2ban"},
			{ID: "goto", Index: tabHistory, Text: "History"},
		}
		if line := u.view.pveRollbackNotice(); line != "" {
			s.notes = append(s.notes, line)
		}
	} else {
		if v.ReadOnly != "" {
			s.notes = append(s.notes, v.modeLine())
		}
		for i, scope := range v.Firewall {
			s.rows = append(s.rows, row{ID: "pve-scope", Index: i, Text: scope.Name + " · " + scope.Path})
		}
		if len(s.rows) > 0 {
			s.notes = append(s.notes, "Proxmox default · management hosts can reach SSH, the web UI, consoles and migration ports.")
		}
		if u.pveWritable() {
			s.rows = append(s.rows, row{ID: "pve-open", Index: int(pveNode), Text: "This node · Add open port…"})
			s.keys = "↑ ↓ Move · Enter Details · o open port · " + keysBrowse
		}
	}
	s.rows = append(s.rows, u.pendingRows()...)
	return s
}

func (u *ui) pveWritable() bool {
	return u.view.Proxmox != nil && u.view.Proxmox.ReadOnly == "" &&
		len(u.view.Proxmox.Firewall) == 2 && u.view.Pending == nil &&
		u.view.Proxmox.Firewall[pveCluster].Error == "" && u.view.Proxmox.Firewall[pveNode].Error == ""
}

func (s pveFirewallScope) option(name string) string {
	inOptions := false
	for _, line := range s.lines() {
		if strings.HasPrefix(line, "[") {
			inOptions = line == "[options]"
			continue
		}
		if key, value, ok := strings.Cut(line, ":"); inOptions && ok && strings.TrimSpace(key) == name {
			value, _, _ = strings.Cut(value, "#")
			return strings.TrimSpace(value)
		}
	}
	return ""
}

func pveOptionDefault(scope pveScope, name string) string {
	if name == "policy_in" {
		return "DROP"
	}
	if scope == pveNode {
		return "1"
	}
	return "0"
}

type pveManagedPort struct {
	Service port
	Enabled bool
}

func (s pveFirewallScope) managedPorts() []pveManagedPort {
	var out []pveManagedPort
	inRules := false
	for _, line := range s.lines() {
		if strings.HasPrefix(line, "[") {
			inRules = line == "[rules]"
			continue
		}
		if !inRules {
			continue
		}
		rule, comment, _ := strings.Cut(line, "#")
		if strings.TrimSpace(comment) != pvePortComment {
			continue
		}
		fields := strings.Fields(rule)
		if len(fields) != 6 || strings.TrimPrefix(fields[0], "|") != "IN" || fields[1] != "ACCEPT" {
			continue
		}
		var protocol, number string
		for i := 2; i < len(fields); i += 2 {
			switch fields[i] {
			case "-p", "-proto":
				protocol = fields[i+1]
			case "-dport":
				number = fields[i+1]
			}
		}
		if p, err := parsePort(number + "/" + protocol); err == nil {
			out = append(out, pveManagedPort{Service: p, Enabled: fields[0] == "IN"})
		}
	}
	return out
}

func (s pveFirewallScope) portEnabled(service port) bool {
	return slices.Contains(s.managedPorts(), pveManagedPort{Service: service, Enabled: true})
}

func (u *ui) proxmoxScopeScreen(index int, config bool) screen {
	v := u.view.Proxmox
	s := screen{keys: "↑ ↓ Scroll · Esc ← Back · r refresh · q quit"}
	if index >= len(v.Firewall) {
		s.rows = []row{{Text: v.modeLine(), Info: true}}
		return s
	}
	scope := v.Firewall[index]
	s.title = scope.Name + " · " + scope.Path
	if config {
		for _, line := range scope.lines() {
			s.rows = append(s.rows, row{Text: line, Info: true})
		}
		return s
	}
	s.rows = append(s.rows, row{ID: "pve-config", Index: index, Text: scope.Name + " · View saved configuration…"})
	if scope.Error != "" {
		s.notes = append(s.notes, scope.Error)
		return s
	}
	keys := []string{"enable"}
	if pveScope(index) == pveCluster {
		keys = append(keys, "policy_in")
	}
	for _, name := range keys {
		edit := pveEdit{Scope: pveScope(index), Option: name, Value: scope.option(name)}
		if edit.Value == "" {
			edit.Value = pveOptionDefault(edit.Scope, name)
		}
		staged := ""
		if other, ok := u.pveQueued(edit); ok {
			edit.Value, staged = other.Value, " · queued"
		}
		s.rows = append(s.rows, row{ID: "pve-option", Index: index, Key: name, Text: edit.label(v.Membership.Node) + staged, Info: !u.pveWritable()})
	}
	ports := scope.managedPorts()
	for _, edit := range u.pveEdits {
		if edit.Scope == pveScope(index) && edit.Option == "" && !edit.Remove &&
			!slices.ContainsFunc(ports, func(p pveManagedPort) bool { return p.Service == edit.Port }) {
			ports = append(ports, pveManagedPort{Service: edit.Port})
		}
	}
	for _, entry := range ports {
		service := entry.Service
		suffix := ""
		if edit, ok := u.pveQueued(pveEdit{Scope: pveScope(index), Port: service}); ok {
			suffix = " · queued open"
			if edit.Remove {
				suffix = " · queued close"
			}
		}
		s.rows = append(s.rows, row{ID: "pve-port-toggle", Index: index, Key: service.String(),
			Text: scope.Name + " · " + service.String() + " · " + onOff(entry.Enabled) + suffix, Info: !u.pveWritable()})
	}
	if u.pveWritable() {
		s.rows = append(s.rows, row{ID: "pve-open", Index: index, Text: scope.Name + " · Add open port…"})
		s.keys = "↑ ↓ Move · Enter Select · Space Toggle · Esc ← Back · r refresh · q quit"
	} else {
		s.keys = "Enter Details · Esc ← Back · r refresh · q quit"
	}
	return s
}

func (u *ui) pveQueued(edit pveEdit) (pveEdit, bool) {
	for _, item := range u.pveEdits {
		if item.Scope == edit.Scope && item.Option == edit.Option && item.Port == edit.Port {
			return item, true
		}
	}
	return pveEdit{}, false
}

func (u *ui) stagePVE(edit pveEdit, unchanged bool) {
	u.pveEdits = slices.DeleteFunc(u.pveEdits, func(other pveEdit) bool {
		return other.Scope == edit.Scope && other.Option == edit.Option && other.Port == edit.Port
	})
	if !unchanged {
		u.pveEdits = append(u.pveEdits, edit)
	}
}

func (u *ui) pveAction(r row, enter bool) {
	if r.ID == "pve-config" {
		u.push(level{kind: "pve-config", index: r.Index, sel: -1})
		return
	}
	if !enter || !u.pveWritable() || r.Index < 0 || r.Index >= len(u.view.Proxmox.Firewall) {
		return
	}
	scope := u.view.Proxmox.Firewall[r.Index]
	switch r.ID {
	case "pve-open":
		u.edit(row{ID: "pve-port", Index: r.Index, Key: scope.Name}, "")
	case "pve-option":
		edit := pveEdit{Scope: pveScope(r.Index), Option: r.Key}
		base := scope.option(r.Key)
		if base == "" {
			base = pveOptionDefault(edit.Scope, r.Key)
		}
		next := base
		if queued, ok := u.pveQueued(edit); ok {
			next = queued.Value
		}
		if r.Key == "enable" {
			edit.Value = "0"
			if next == "0" {
				edit.Value = "1"
			}
		} else {
			policies := []string{"DROP", "REJECT", "ACCEPT"}
			edit.Value = policies[(slices.Index(policies, next)+1)%len(policies)]
		}
		u.stagePVE(edit, edit.Value == base)
	case "pve-port-toggle":
		service, err := parsePort(r.Key)
		if err != nil {
			u.err = displayError(err)
			return
		}
		edit := pveEdit{Scope: pveScope(r.Index), Port: service}
		if _, queued := u.pveQueued(edit); queued {
			u.stagePVE(edit, true)
		} else {
			edit.Remove = scope.portEnabled(service)
			u.stagePVE(edit, false)
		}
	}
}

func (u *ui) finishPVEPort() error {
	if !u.pveWritable() {
		return errors.New("Proxmox firewall changes are unavailable")
	}
	service, err := parsePort(strings.TrimSpace(string(u.buffer)))
	if err != nil {
		return err
	}
	index := u.field.Index
	scope := u.view.Proxmox.Firewall[index]
	edit := pveEdit{Scope: pveScope(index), Port: service}
	u.stagePVE(edit, scope.portEnabled(service))
	u.pop()
	return nil
}

func (u *ui) preparePVE() tea.Cmd {
	if u.view.Pending != nil {
		u.push(level{kind: "confirm", sel: -1})
		return nil
	}
	if !u.pveWritable() {
		u.err = "Proxmox configuration changes are unavailable."
		return nil
	}
	if len(u.pveEdits) == 0 && !u.fail2ban.Setup && len(u.fail2ban.Jails) == 0 {
		u.err = "No changes are queued."
		return nil
	}
	u.busy = true
	before := pveFiles{Node: u.view.Proxmox.Membership.Node}
	for i, scope := range u.view.Proxmox.Firewall {
		before.Files[i] = scope.File
	}
	edits := slices.Clone(u.pveEdits)
	fail2ban := u.fail2ban
	return func() tea.Msg {
		p, err := newServicePlanForHost("Update Proxmox settings", true)
		if err == nil && len(edits) > 0 {
			err = checkPVEState(before)
		}
		if err == nil {
			p.setPVE(edits, before)
			err = p.setFail2ban(fail2ban, u.login)
		}
		return planMsg{p, err}
	}
}

func pveFirewallEnabled(value string) bool {
	number, _ := strconv.Atoi(value)
	return number != 0
}

func pvePreview(p *pvePlan) string {
	var lines []string
	for _, edit := range p.Edits {
		lines = append(lines, fmt.Sprintf("%s\n", edit.label(p.Before.Node)))
	}
	return strings.Join(lines, "")
}
