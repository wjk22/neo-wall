package main

import (
	"reflect"
	"slices"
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
		Mode: u.platform.pveName(), Membership: pveMembership{Node: "node-a"}, ReadOnly: "the cluster has no quorum",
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
	press(u, "enter", "enter")
	if s := u.screen(); !strings.Contains(s.title, "This node") || len(s.rows) != 2 ||
		!strings.Contains(rowText(s.rows[1]), "8007") {
		t.Fatalf("unexpected scoped firewall view: %+v", s)
	}
	press(u, "esc", "esc", "o", "l", "v", "a")
	if u.kind() != "" || u.draftChanges() != 0 {
		t.Fatal("a Debian firewall shortcut was reachable in Proxmox mode")
	}
	press(u, "tab")
	if u.tab != tabSSH {
		t.Fatal("Proxmox tab navigation exposed a Debian-only tab")
	}
}

func TestProxmoxProjectionUsesScopedDigestsAndRestoresRuleOrder(t *testing.T) {
	first := map[string]any{"action": "DROP", "type": "in"}
	service := port{"tcp", 8007}
	state := pveAPIState{Options: map[string]any{}, Rules: []map[string]any{first},
		OptionDigest: "options-digest", RuleDigest: "rules-digest"}
	option := pveEdit{Scope: pveCluster, Option: "policy_in", Value: "ACCEPT"}
	args, undo, err := option.project(&state, "node-a")
	if err != nil || !slices.Equal(args, []string{"set", "/cluster/firewall/options", "--digest", "options-digest", "--policy_in", "ACCEPT"}) {
		t.Fatalf("option: %v %v", args, err)
	}
	args, _, err = undo.project(&state, "node-a")
	if err != nil || !slices.Equal(args, []string{"set", "/cluster/firewall/options", "--digest", "options-digest", "--delete", "policy_in"}) ||
		len(state.Options) != 0 {
		t.Fatalf("option restoration: %v %v %v", args, state.Options, err)
	}
	open := pveEdit{Scope: pveNode, Port: service, RuleStep: pveCreatePort}
	args, undo, err = open.project(&state, "node-a")
	if err != nil || len(args) < 4 || !slices.Equal(args[:4], []string{"create", "/nodes/node-a/firewall/rules", "--digest", "rules-digest"}) ||
		!reflect.DeepEqual(state.Rules, []map[string]any{pvePortRule(service, false), first}) {
		t.Fatalf("rule creation: %v %v %v", args, state.Rules, err)
	}
	move := pveEdit{Scope: pveNode, Port: service, RuleStep: pveMovePort, Position: pveLastPosition}
	args, moveBack, err := move.project(&state, "node-a")
	if err != nil || !slices.Equal(args, []string{"set", "/nodes/node-a/firewall/rules/0", "--digest", "rules-digest", "--moveto", "2"}) ||
		!reflect.DeepEqual(state.Rules, []map[string]any{first, pvePortRule(service, false)}) {
		t.Fatalf("move behind existing rules: %v %v %v", args, state.Rules, err)
	}
	enable := pveEdit{Scope: pveNode, Port: service, RuleStep: pveEnablePort}
	args, disable, err := enable.project(&state, "node-a")
	if err != nil || !slices.Equal(args, []string{"set", "/nodes/node-a/firewall/rules/1", "--digest", "rules-digest", "--enable", "1"}) ||
		!reflect.DeepEqual(state.Rules, []map[string]any{first, pvePortRule(service, true)}) {
		t.Fatalf("enable after move: %v %v %v", args, state.Rules, err)
	}
	for _, step := range []pveEdit{disable, moveBack} {
		if _, _, err := step.project(&state, "node-a"); err != nil {
			t.Fatal(err)
		}
	}
	args, _, err = undo.project(&state, "node-a")
	if err != nil || !slices.Equal(args, []string{"delete", "/nodes/node-a/firewall/rules/0", "--digest", "rules-digest"}) ||
		!reflect.DeepEqual(state.Rules, []map[string]any{first}) {
		t.Fatalf("rule deletion: %v %v %v", args, state.Rules, err)
	}
}

func TestProxmoxClusterSSHGuards(t *testing.T) {
	for _, tc := range []struct {
		port    uint16
		root    string
		duo     bool
		wantErr string
	}{
		{2222, "prohibit-password", false, pveSSHPortReason},
		{22, "no", false, pveSSHRootReason},
		{22, "yes", true, pveSSHDuoReason},
		{22, "prohibit-password", false, ""},
	} {
		change := &sshChange{Before: sshSnapshot{Ports: []uint16{22}},
			After: sshSnapshot{Ports: []uint16{tc.port}, Files: files{
				sshdDropinPath: {Data: []byte("PermitRootLogin " + tc.root + "\n")},
			}}, DuoEnabled: tc.duo}
		err := verifyPVEClusterSSH(change)
		if err == nil && tc.wantErr != "" || err != nil && err.Error() != tc.wantErr {
			t.Errorf("%+v: %v", tc, err)
		}
	}
}
