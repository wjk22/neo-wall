package main

import (
	"errors"
	"path/filepath"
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

func TestProxmoxRecoversInterruptedMutation(t *testing.T) {
	edit := pveEdit{Scope: pveCluster, Option: "policy_in", Value: "ACCEPT"}
	undo := pveEdit{Scope: pveCluster, Option: "policy_in", Value: "DROP"}
	rules := []map[string]any{pvePortRule(port{"tcp", 8007}, true)}
	snapshot := func(policy string) pveFiles {
		return pveFiles{Node: "node-a", Files: [2]savedFile{
			{Present: true, Mode: 0640, Data: []byte("[OPTIONS]\nenable: 1\npolicy_in: " + policy +
				"\n\n[RULES]\nIN ACCEPT -p tcp -dport 8007 # nwall open port\n")},
		}}
	}
	old, changed := snapshot("DROP"), snapshot("ACCEPT")
	for _, phase := range []struct {
		name     string
		rollback bool
	}{{"apply", false}, {"rollback", true}} {
		t.Run(phase.name, func(t *testing.T) {
			trial := pveTrial{Expected: old, Undo: []pveEdit{}}
			step := &pveInFlight{Edit: edit, Inverse: undo, Rollback: phase.rollback, Rules: rules,
				Options: map[string]any{"policy_in": "ACCEPT", "enable": float64(1)}}
			current := changed
			wantUndo := []pveEdit{undo}
			if phase.rollback {
				trial.Expected, current = changed, old
				trial.Undo = append(trial.Undo, undo)
				step.Edit, step.Inverse = undo, edit
				step.Options["policy_in"] = "DROP"
				wantUndo = []pveEdit{}
			}
			trial.InFlight = step
			path := filepath.Join(t.TempDir(), "pending.json")
			if err := saveJSON(path, pending{PVE: &trial}); err != nil {
				t.Fatal(err)
			}
			// PVE has committed the mutation. Load the pre-call record that
			// remains when the process dies before it can record progress.
			var recovered pending
			if err := loadJSON(path, &recovered); err != nil {
				t.Fatal(err)
			}
			next, applied, err := recovered.PVE.resolve(current, func(scope pveScope, files pveFiles) (pveAPIState, error) {
				if scope != pveCluster || !reflect.DeepEqual(files, current) {
					t.Fatal("recovery read the wrong scope or snapshot")
				}
				return pveAPIState{Options: step.Options, Rules: rules}, nil
			})
			if err != nil || !applied || next.InFlight != nil || !reflect.DeepEqual(next.Expected, current) ||
				!slices.Equal(next.Undo, wantUndo) {
				t.Fatalf("recovered %+v, applied %t, error %v", next, applied, err)
			}
			next, applied, err = recovered.PVE.resolve(trial.Expected, func(pveScope, pveFiles) (pveAPIState, error) {
				t.Fatal("an unchanged file should not need an API read")
				return pveAPIState{}, nil
			})
			if err != nil || applied || next.InFlight != nil || !slices.Equal(next.Undo, trial.Undo) {
				t.Fatalf("unexecuted step %+v, applied %t, error %v", next, applied, err)
			}
		})
	}
}

func TestProxmoxInterruptedMutationPreservesOtherEdits(t *testing.T) {
	trial := pveTrial{Expected: pveFiles{Node: "node-a"},
		InFlight: &pveInFlight{Edit: pveEdit{Scope: pveCluster, Option: "enable", Value: "1"},
			Options: map[string]any{"enable": float64(1)}}}
	for _, test := range []struct {
		name        string
		clusterFile string
		nodeFile    string
		options     map[string]any
	}{
		{"the other scope changed", "[OPTIONS]\nenable: 1\n", "[OPTIONS]\nenable: 0\n", trial.InFlight.Options},
		{"an IP set was added", "[OPTIONS]\nenable: 1\n[IPSET management]\n192.0.2.0/24\n", "", trial.InFlight.Options},
		{"unparsed rule text was added", "[OPTIONS]\nenable: 1\n[RULES]\nignored line\n", "", trial.InFlight.Options},
		{"a file comment was added", "# keep this\n[OPTIONS]\nenable: 1\n", "", trial.InFlight.Options},
		{"another option changed", "[OPTIONS]\nenable: 1\npolicy_in: ACCEPT\n", "", map[string]any{
			"enable": float64(1), "policy_in": "ACCEPT",
		}},
		{"an option was replaced", "[OPTIONS]\nenable: 0\n", "", map[string]any{"enable": float64(0)}},
	} {
		t.Run(test.name, func(t *testing.T) {
			current := trial.Expected
			current.Files[pveCluster] = savedFile{Present: true, Data: []byte(test.clusterFile)}
			if test.nodeFile != "" {
				current.Files[pveNode] = savedFile{Present: true, Data: []byte(test.nodeFile)}
			}
			next, applied, err := trial.resolve(current, func(pveScope, pveFiles) (pveAPIState, error) {
				return pveAPIState{Options: test.options}, nil
			})
			if !errors.Is(err, errPVEChanged) || applied || !reflect.DeepEqual(next, trial) {
				t.Fatalf("external edit accepted: %+v, applied %t, error %v", next, applied, err)
			}
		})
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
