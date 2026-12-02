package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	tea "charm.land/bubbletea/v2"
)

const pveMount = "/etc/pve"
const missingPVE = "pmxcfs is not mounted at /etc/pve"

type pveMembership struct {
	Node    string `json:"nodename"`
	Cluster *struct {
		Quorate int `json:"quorate"`
	} `json:"cluster"`
}

func parsePVEMembership(data []byte) (pveMembership, error) {
	var m pveMembership
	if err := json.Unmarshal(data, &m); err != nil {
		return m, err
	}
	if m.Node == "" || m.Node == "." || m.Node == ".." || filepath.Base(m.Node) != m.Node {
		return m, errors.New("pmxcfs did not report a valid local node")
	}
	return m, nil
}

func (m pveMembership) readOnly() string {
	if m.Cluster != nil && m.Cluster.Quorate != 1 {
		return "the cluster has no quorum"
	}
	return ""
}

type pveFirewallScope struct {
	Name, Path string
	File       savedFile
	Error      string
}

type proxmoxView struct {
	Mode, ReadOnly string
	Firewall       []pveFirewallScope
}

func (p hostPlatform) pveName() string {
	version := p.PVEVersion
	if _, rest, ok := strings.Cut(version, ":"); ok {
		version = rest
	}
	major, _, _ := strings.Cut(version, ".")
	return "Proxmox VE " + terminalText(major)
}

func inspectProxmox(platform hostPlatform) snapshot {
	host, _ := os.Hostname()
	pve := &proxmoxView{Mode: platform.pveName()}
	v := snapshot{Host: "nwall · " + terminalText(host), Proxmox: pve}
	mount, err := run(nil, "findmnt", "-n", "-r", "-o", "FSTYPE", "--mountpoint", pveMount)
	if err != nil || strings.TrimSpace(string(mount)) != "fuse" {
		pve.ReadOnly = missingPVE
		return v
	}
	data, err := os.ReadFile(filepath.Join(pveMount, ".members"))
	if err != nil {
		pve.ReadOnly = "pmxcfs membership could not be read"
		return v
	}
	membership, err := parsePVEMembership(data)
	if err != nil {
		pve.ReadOnly = "pmxcfs membership could not be read: " + displayError(err)
		return v
	}
	pve.ReadOnly = membership.readOnly()
	pve.Firewall = []pveFirewallScope{
		{Name: "Cluster-wide", Path: filepath.Join(pveMount, "firewall", "cluster.fw")},
		{Name: "This node (" + terminalText(membership.Node) + ")", Path: filepath.Join(pveMount, "nodes", membership.Node, "host.fw")},
	}
	for i := range pve.Firewall {
		scope := &pve.Firewall[i]
		scope.File, err = readFile(scope.Path)
		if err != nil {
			scope.Error = displayError(err)
		}
	}
	return v
}

func (v proxmoxView) modeLine() string {
	if v.ReadOnly != "" {
		return v.Mode + " · read-only · " + v.ReadOnly
	}
	return v.Mode + " · Proxmox firewall inspection"
}

func dispatchProxmox(platform hostPlatform, args []string) error {
	if len(args) == 0 {
		login, sshErr := activeLogin()
		u := newUI(login, sshErr)
		u.platform = platform
		_, err := tea.NewProgram(u).Run()
		return err
	}
	command := args[0]
	switch command {
	case "status", "install":
		if len(args) != 1 {
			return fmt.Errorf("usage: nwall %s", command)
		}
		if command == "install" {
			return install(false)
		}
		v := inspectProxmox(platform)
		fmt.Println(v.Proxmox.modeLine())
		fmt.Println(v.Host)
		for _, scope := range v.Proxmox.Firewall {
			fmt.Printf("%s · %s\n", scope.Name, scope.Path)
			for _, line := range scope.lines() {
				fmt.Println("  " + line)
			}
		}
		return nil
	case "nat", "ipv6", "flush", "init", "lock":
		return fmt.Errorf("nwall %s is unavailable in Proxmox mode", command)
	case "open", "confirm", "__rollback", "__ssh-boot-rollback", "__duo-verified":
		return errors.New("this build provides read-only Proxmox firewall inspection")
	default:
		return fmt.Errorf("unknown command %q. See nwall --help", command)
	}
}

func (s pveFirewallScope) lines() []string {
	if s.Error != "" {
		return []string{s.Error}
	}
	var lines []string
	section := ""
	var labeled bool
	for _, line := range strings.Split(string(s.File.Data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") {
			title, _, _ := strings.Cut(line, "#")
			section = strings.ToLower(strings.TrimSpace(title))
			labeled = false
			continue
		}
		switch section {
		case "[options]", "[rules]", "[ipset management]":
			if !labeled {
				lines = append(lines, section)
				labeled = true
			}
			lines = append(lines, terminalText(line))
		}
	}
	if len(lines) == 0 {
		return []string{"No firewall overrides"}
	}
	return lines
}

const pveBrowseKeys = "← Tab bar · Shift ← → Switch tab · r refresh · q quit"

func (u *ui) proxmoxScreen() screen {
	v := u.view.Proxmox
	s := screen{keys: pveBrowseKeys}
	if u.tab == tabStatus {
		s.rows = []row{
			{Text: v.modeLine(), Info: true},
			{Text: u.view.Host, Info: true},
			{Text: "nwall " + buildVersion + " (" + buildHash + ")", Info: true},
			{ID: "goto", Index: tabFirewall, Text: "Firewall"},
		}
		s.keys = "Enter Open the tab · " + s.keys
		return s
	}
	if v.ReadOnly != "" {
		s.notes = append(s.notes, v.modeLine())
	}
	for i, scope := range v.Firewall {
		s.rows = append(s.rows, row{ID: "pve-scope", Index: i, Text: scope.Name + " · " + scope.Path})
	}
	if len(s.rows) > 0 {
		s.notes = append(s.notes, "Proxmox default · the management IP set allows web UI, console and SSH access.")
		s.keys = "↑ ↓ Move · Enter Details · " + s.keys
	}
	return s
}

func (u *ui) proxmoxScopeScreen(index int) screen {
	s := screen{keys: "↑ ↓ Scroll · Esc ← Back · r refresh · q quit"}
	v := u.view.Proxmox
	if index >= len(v.Firewall) {
		s.rows = []row{{Text: v.modeLine(), Info: true}}
		return s
	}
	scope := v.Firewall[index]
	s.title = scope.Name + " · " + scope.Path
	for _, line := range scope.lines() {
		s.rows = append(s.rows, row{Text: line, Info: true})
	}
	return s
}
