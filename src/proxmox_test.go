package main

import (
	"strings"
	"testing"
)

func TestProxmoxModeFollowsPackageStatus(t *testing.T) {
	packages := "pve-firewall\tinstalled\t6.0.9\nproxmox-backup-server\tinstalled\t4.2.14-1\n"
	if got := pvePackageVersion(packages + "pve-manager\tconfig-files\t9.3.1\n"); got != "" {
		t.Fatalf("Debian mode selected pve-manager version %q", got)
	}
	if got := pvePackageVersion(packages + "pve-manager:amd64\tinstalled\t9.3.1\n"); got != "9.3.1" {
		t.Fatalf("Proxmox mode version = %q", got)
	}
}

func TestProxmoxMembership(t *testing.T) {
	for _, tc := range []struct {
		json, reason string
	}{
		{`{"nodename":"solo"}`, ""},
		{`{"nodename":"node-a","cluster":{"nodes":2,"quorate":1}}`, ""},
		{`{"nodename":"node-a","cluster":{"nodes":2,"quorate":0}}`, "the cluster has no quorum"},
		{`{"nodename":"node-a","cluster":{"nodes":2}}`, "the cluster has no quorum"},
	} {
		m, err := parsePVEMembership([]byte(tc.json))
		if err != nil || m.readOnly() != tc.reason {
			t.Errorf("%s: read-only reason %q, err %v", tc.json, m.readOnly(), err)
		}
	}
	if _, err := parsePVEMembership([]byte(`{"nodename":"../invalid"}`)); err == nil {
		t.Fatal("invalid node names must not become firewall file paths")
	}
}

func TestProxmoxReadOnlyNavigation(t *testing.T) {
	u := newUI(loginSession{}, nil)
	u.platform = hostPlatform{PVEVersion: "9.3.1"}
	v := &proxmoxView{
		Mode: u.platform.pveName(),
		Firewall: []pveFirewallScope{
			{Name: "Cluster-wide", Path: "/etc/pve/firewall/cluster.fw"},
			{Name: "This node (node-a)", Path: "/etc/pve/nodes/node-a/host.fw", File: savedFile{
				Present: true, Data: []byte("[RULES]\nIN ACCEPT -p tcp -dport 8007\n"),
			}},
		},
	}
	u.Update(viewMsg{reloadSettings: true, view: snapshot{Proxmox: v}})
	press(u, "enter")
	goTo(t, u, "This node")
	press(u, "enter")
	if s := u.screen(); !strings.Contains(s.title, "This node") || len(s.rows) != 2 ||
		!strings.Contains(rowText(s.rows[1]), "8007") {
		t.Fatalf("unexpected scoped firewall view: %+v", s)
	}
	press(u, "esc", "o", "l", "v", "a")
	if u.kind() != "" || u.draftChanges() != 0 {
		t.Fatal("a Debian firewall shortcut was reachable in Proxmox mode")
	}
	press(u, "tab")
	if u.tab != tabStatus {
		t.Fatal("Proxmox tab navigation exposed a Debian-only tab")
	}
}
