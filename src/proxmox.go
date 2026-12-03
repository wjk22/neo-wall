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
		Nodes   int `json:"nodes"`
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
	Membership     pveMembership
}

func (p hostPlatform) pveName() string {
	version := p.PVEVersion
	if _, rest, ok := strings.Cut(version, ":"); ok {
		version = rest
	}
	major, _, _ := strings.Cut(version, ".")
	return "Proxmox VE " + terminalText(major)
}

func readPVEMembership() (pveMembership, error) {
	mount, err := run(nil, "findmnt", "-n", "-r", "-o", "FSTYPE", "--mountpoint", pveMount)
	if err != nil || strings.TrimSpace(string(mount)) != "fuse" {
		return pveMembership{}, errors.New(missingPVE)
	}
	data, err := os.ReadFile(filepath.Join(pveMount, ".members"))
	if err != nil {
		return pveMembership{}, fmt.Errorf("pmxcfs membership could not be read: %w", err)
	}
	membership, err := parsePVEMembership(data)
	if err != nil {
		return pveMembership{}, fmt.Errorf("pmxcfs membership could not be read: %w", err)
	}
	return membership, nil
}

func writablePVEMembership() (pveMembership, error) {
	m, err := readPVEMembership()
	if err != nil {
		return m, err
	}
	if reason := m.readOnly(); reason != "" {
		return m, errors.New(reason)
	}
	return m, nil
}

func inspectProxmox(platform hostPlatform) snapshot {
	host, _ := os.Hostname()
	pve := &proxmoxView{Mode: platform.pveName()}
	v := snapshot{Host: "nwall · " + terminalText(host), Proxmox: pve}
	membership, err := readPVEMembership()
	if err != nil {
		pve.ReadOnly = displayError(err)
		return v
	}
	pve.Membership = membership
	pve.ReadOnly = membership.readOnly()
	for _, where := range []pveScope{pveCluster, pveNode} {
		scope := pveFirewallScope{Name: where.label(membership.Node), Path: where.file(membership.Node)}
		scope.File, err = readFile(scope.Path)
		if err != nil {
			scope.Error = displayError(err)
		}
		pve.Firewall = append(pve.Firewall, scope)
	}
	return v
}

func (v proxmoxView) modeLine() string {
	if v.ReadOnly != "" {
		return v.Mode + " · read-only · " + v.ReadOnly
	}
	return v.Mode + " · nwall manages the Proxmox firewall"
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
		if err := inspectPVEHistory(&v); err != nil {
			return err
		}
		fmt.Println(v.Proxmox.modeLine())
		fmt.Println(v.Host)
		if line := v.pveRollbackNotice(); line != "" {
			fmt.Println(line)
		}
		if v.Pending != nil {
			fmt.Printf("Apply pending · %d s remaining\n", remaining(v.Pending))
		}
		for _, scope := range v.Proxmox.Firewall {
			fmt.Printf("%s · %s\n", scope.Name, scope.Path)
			for _, line := range scope.lines() {
				fmt.Println("  " + line)
			}
		}
		return nil
	case "forward", "nat", "ipv6", "flush", "init", "lock":
		return fmt.Errorf("nwall %s is unavailable in Proxmox mode", command)
	case "open":
		if len(args) != 2 {
			return errors.New("usage: nwall open PORT")
		}
		service, err := parsePort(args[1])
		if err != nil {
			return err
		}
		login, err := activeLogin()
		if err != nil {
			return err
		}
		before, err := readPVEFiles()
		if err != nil {
			return err
		}
		scope := pveFirewallScope{File: before.Files[pveNode]}
		if scope.portEnabled(service) {
			fmt.Printf("%s · %s already has an enabled nwall rule.\n", pveNode.label(before.Node), service)
			return nil
		}
		p, err := newServicePlanForHost("Open a Proxmox firewall port", true)
		if err != nil {
			return err
		}
		p.setPVE([]pveEdit{{Scope: pveNode, Port: service}}, before)
		return runPlanCommand(p, login)
	case "confirm":
		if len(args) != 1 {
			return errors.New("usage: nwall confirm")
		}
		login, err := activeLogin()
		if err != nil {
			return err
		}
		notice, err := confirmApply(login.ssh, true)
		if err == nil {
			fmt.Println(notice)
		}
		return err
	case "__rollback":
		if len(args) == 2 {
			return rollback(args[1], true)
		}
	case "__pve-boot-rollback":
		if len(args) == 1 {
			return rollbackPVEAtBoot()
		}
	case "__ssh-boot-rollback":
		if len(args) == 1 {
			return rollbackSSHAtBoot(true)
		}
	case "__duo-verified":
		if len(args) == 1 {
			return verifyDuoAuthentication()
		}
	}
	return fmt.Errorf("unknown command %q. See nwall --help", command)
}

func inspectPVEHistory(v *snapshot) error {
	var err error
	if v.History, err = historyList(); err != nil {
		return err
	}
	v.Pending, err = currentPending()
	return err
}

func (v snapshot) pveRollbackNotice() string {
	for _, entry := range v.History {
		if entry.PVE {
			if entry.Status == "rollback stopped" {
				return "Rollback stopped after an external Proxmox edit. See the expected and observed configurations in History (" + entry.ID + ")."
			}
			break
		}
	}
	return ""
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
