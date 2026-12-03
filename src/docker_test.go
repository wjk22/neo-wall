package main

import (
	"bytes"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func TestDockerBlockDraftAndSavedRules(t *testing.T) {
	binding := dockerBinding{netip.MustParseAddrPort("0.0.0.0:18080"), "tcp"}
	c := dockerContainer{ID: "test", State: "running",
		Ports: []dockerPort{{IP: "0.0.0.0", PublicPort: 18080, PrivatePort: 80, Type: "tcp"}}}
	u := &ui{loaded: true, draft: defaults(22)}
	u.view.Docker.Containers = []dockerContainer{c}
	u.view.Firewall = new(firewall)
	*u.view.Firewall = u.draft

	detail := u.dockerPortScreen("test "+binding.String(), "")
	if detail.rows[2].ID != "docker-toggle" || !strings.Contains(detail.rows[0].Text, "⚠") ||
		!slices.ContainsFunc(detail.rows, func(r row) bool { return strings.Contains(r.Text, "127.0.0.1:18080:80/tcp") }) {
		t.Fatalf("unexpected port screen: %#v", detail.rows)
	}
	u.levelAction(detail.rows[2], false)
	if u.draftChanges() != 0 {
		t.Fatal("Right must leave the draft unchanged")
	}
	u.levelAction(detail.rows[2], true)
	if u.draftChanges() != 1 || !slices.Equal(u.draft.DockerBlocks, []dockerBinding{binding}) {
		t.Fatalf("unexpected queued block: %#v", u.draft.DockerBlocks)
	}
	data, err := managed(&u.draft)
	if err != nil {
		t.Fatal(err)
	}
	_, restored, _, err := splitConfig(data)
	if err != nil || restored == nil || !slices.Equal(restored.DockerBlocks, u.draft.DockerBlocks) {
		t.Fatalf("Docker block did not survive saving: %#v, %v", restored, err)
	}
	if !strings.Contains(string(data), "hook prerouting priority dstnat - 5") ||
		!strings.Contains(string(data), "meta nfproto ipv4 fib daddr type local ct direction original tcp dport 18080") ||
		strings.Contains(string(data), "DOCKER-USER") || strings.Contains(string(data), "flush ruleset") {
		t.Fatalf("unexpected Docker block rules: %s", data)
	}
	u.levelAction(detail.rows[2], true)
	if u.draftChanges() != 0 {
		t.Fatal("removing the queued block should undo the change")
	}
}

func TestRelayDefaultProposalAndLaterDiscovery(t *testing.T) {
	settings := relaySettings([]string{"RELAY_PORT=14223", "ADMIN_HTTPS_PORT='14443'", "ADMIN_PORT=4060", "TOKEN_VERIFIER=ignored"})
	relay := relayFromSettings(settings, true, false)
	saved := defaults(22)
	for _, f := range []*firewall{nil, &saved} {
		u := newUI(loginSession{}, nil)
		_, _ = u.Update(viewMsg{view: snapshot{Firewall: f, Docker: dockerView{Relay: relay}}, reloadSettings: true})
		if len(u.draft.Relay) != 2 || !u.draft.Relay[0].Enabled || !u.draft.Relay[1].Enabled {
			t.Fatalf("relay not in first proposal: %#v", u.draft.Relay)
		}
		if f != nil && u.draftChanges() != 1 {
			t.Fatalf("late installation counts as %d changes", u.draftChanges())
		}
		if got := u.draft.render(nil); !strings.Contains(got, "tcp dport 14223 jump accept_port") ||
			!strings.Contains(got, "tcp dport 14443 jump accept_port") || strings.Contains(got, "dport 4060") {
			t.Fatalf("incorrect relay rules: %s", got)
		}
	}
	saved.proposeRelay(relay)
	closed := saved
	closed.Relay = slices.Clone(saved.Relay)
	closed.Relay[0].Enabled = false
	lines := firewallChanges(&saved, &closed)
	if len(lines) != 1 || !strings.Contains(lines[0], "Agents and viewers will be unable to reach the relay") {
		t.Fatalf("missing close warning: %v", lines)
	}
	closed.proposeRelay(relay)
	rules := closed.render(nil)
	drop := strings.Index(rules, "ct direction original tcp dport 14223 jump drop_port")
	established := strings.Index(rules, "ct direction original ct state established,related")
	if closed.Relay[0].Enabled || drop < 0 || established <= drop {
		t.Fatalf("refresh restored an intentionally closed relay port: %#v", closed.Relay)
	}
	_, script, err := initializationRules(nil)
	if err != nil || string(script) != tableReset {
		t.Fatalf("fresh init must keep nwall inactive: %q, %v", script, err)
	}
}

func TestBridgedRelayAndCaddy(t *testing.T) {
	settings := map[string]string{"RELAY_PORT": "14223"}
	bridged := relayFromSettings(settings, false, false)
	bridged.ContainerID = "relay-id"
	if !bridged.Known || len(bridged.Rules) != 0 {
		t.Fatalf("bridged relay proposed host allowances: %#v", bridged)
	}
	c := dockerContainer{ID: bridged.ContainerID, State: "running", Ports: []dockerPort{
		{IP: "0.0.0.0", PublicPort: 14223, PrivatePort: 14223, Type: "tcp"},
	}}
	u := &ui{view: snapshot{Docker: dockerView{Relay: bridged}}}
	line, warning := u.dockerMappingText(c, c.published()[0])
	if warning || !strings.Contains(line, "Neo Remote relay · 14223") || !strings.Contains(line, "published · may bypass host input") {
		t.Fatalf("incorrect public mapping: %q, warning=%v", line, warning)
	}
	withCaddy := relayFromSettings(settings, true, true)
	if len(withCaddy.Rules) != 3 || withCaddy.Rules[1].Number != 80 || withCaddy.Rules[2].Number != 443 {
		t.Fatalf("missing Caddy HTTP/HTTPS rules: %#v", withCaddy.Rules)
	}
}

func TestCommandProposalsPreserveRelay(t *testing.T) {
	relay := relayFromSettings(map[string]string{"RELAY_PORT": "14223", "ADMIN_HTTPS_PORT": "14443"}, true, false)
	admin := &sshSession{Local: netip.MustParseAddrPort("192.0.2.5:22")}
	saved := defaults(22)
	commands := []struct {
		name string
		args []string
	}{
		{"open", []string{"8443"}},
		{"open", []string{"14223"}},
		{"nat", []string{"lan0", "wan0"}},
		{"ipv6", []string{"on"}},
	}
	for _, current := range []*firewall{nil, &saved} {
		host := "fresh"
		if current != nil {
			host = "late relay"
		}
		for _, command := range commands {
			t.Run(host+"/"+command.name+"/"+strings.Join(command.args, " "), func(t *testing.T) {
				p, err := commandProposal(command.name, command.args, current, admin, relay)
				if err != nil || p.Firewall == nil || !slices.Equal(p.Firewall.Relay, relay.Rules) {
					t.Fatalf("CLI failed to stage relay rules: %+v, %v", p.Firewall, err)
				}
				if slices.Contains(p.Firewall.Ports, port{"tcp", 14223}) {
					t.Fatal("CLI duplicated the named relay port")
				}
				if _, err := planBootFile(savedFile{}, p.Firewall, nil); err != nil {
					t.Fatalf("CLI proposal cannot be sealed: %v", err)
				}
			})
		}
	}

	saved.Ports = []port{{"tcp", 14223}, {"tcp", 8443}}
	p, err := commandProposal("open", []string{"14223"}, &saved, admin, relay)
	if err != nil || p.Firewall != nil || !strings.Contains(p.Summary, "already listed in the saved open ports") ||
		!slices.Equal(saved.Ports, []port{{"tcp", 14223}, {"tcp", 8443}}) {
		t.Fatalf("saved manual allowance was ignored or mutated: %+v, %+v, %v", p, saved, err)
	}
	saved.Ports = nil
	saved.Relay = slices.Clone(relay.Rules)
	p, err = commandProposal("open", []string{"14223"}, &saved, admin, relay)
	if err != nil || p.Firewall != nil {
		t.Fatalf("saved open relay should be a no-op: %+v, %v", p, err)
	}
	saved.Relay[0].Enabled = false
	p, err = commandProposal("open", []string{"8443"}, &saved, admin, relay)
	if err != nil || p.Firewall == nil || p.Firewall.Relay[0].Enabled {
		t.Fatalf("an unrelated CLI change re-enabled the relay: %+v, %v", p.Firewall, err)
	}
	p, err = commandProposal("open", []string{"14223"}, &saved, admin, relay)
	if err != nil || p.Firewall == nil || !p.Firewall.Relay[0].Enabled || saved.Relay[0].Enabled {
		t.Fatalf("an explicit CLI open didn't queue a relay change independently of saved state: %+v, %v", p.Firewall, err)
	}
}

func TestSSHMoveProposesRelay(t *testing.T) {
	relay := relayFromSettings(map[string]string{"RELAY_PORT": "14223", "ADMIN_HTTPS_PORT": "14443"}, true, false)
	admin := &sshSession{Local: netip.MustParseAddrPort("192.0.2.5:22")}
	f := sshMoveFirewall(nil, admin, relay, 2222, []uint16{22})
	if !f.SSH || f.SSHPort != 2222 || !slices.Equal(f.Relay, relay.Rules) {
		t.Fatalf("first SSH move omitted the named allowances: %+v", f)
	}
	saved := defaults(22)
	saved.Relay = []relayRule{{relayPublic, 14223, false}}
	saved.Ports = []port{{"tcp", 22}, {"tcp", 2222}, {"udp", 2222}}
	f = sshMoveFirewall(&saved, admin, relay, 2222, []uint16{22})
	if !slices.Equal(f.Relay, []relayRule{{relayPublic, 14223, false}, {relayAdmin, 14443, true}}) ||
		!slices.Equal(f.Ports, []port{{"udp", 2222}}) || len(saved.Ports) != 3 {
		t.Fatalf("SSH move changed saved relay state or mishandled SSH allowances: %+v", f)
	}
}

func TestRelayDiscoveryWarningInBothPreviews(t *testing.T) {
	relay := relayFromSettings(map[string]string{"RELAY_PORT": "invalid"}, true, false)
	f := defaults(22)
	p := plan{Summary: "Update rules", Firewall: &f, RelayWarning: relay.warning(&f)}
	if relay.Error == "" || !strings.Contains(p.RelayWarning, relay.Error) || !strings.Contains(p.RelayWarning, "Default deny") {
		t.Fatalf("the relay error lacks its default-deny consequence: %q", p.RelayWarning)
	}
	var cli bytes.Buffer
	writePlanPreview(&cli, p)
	if !strings.Contains(cli.String(), "Warning: "+p.RelayWarning) {
		t.Fatalf("CLI preview omitted the warning: %q", cli.String())
	}
	u := &ui{preview: p}
	view := u.levelScreen(level{kind: "preview"})
	if len(view.rows) == 0 || view.rows[0].Palette != "warn" || view.rows[0].Text != p.RelayWarning {
		t.Fatalf("TUI preview omitted the warning: %+v", view.rows)
	}
}

func TestDockerBlockRejectsConflictingHostRules(t *testing.T) {
	service := port{"tcp", 14223}
	for _, addr := range []netip.Addr{netip.IPv4Unspecified(), netip.IPv6Unspecified()} {
		t.Run(addr.String(), func(t *testing.T) {
			f := defaults(22)
			block := dockerBinding{netip.AddrPortFrom(addr, service.Number), service.Protocol}
			f.DockerBlocks = []dockerBinding{block}
			f.Ports = []port{service}
			if err := f.validate(); err == nil || !strings.Contains(err.Error(), "open port 14223/tcp") {
				t.Fatalf("Docker block hid a manual open port: %v", err)
			}
			relay := relayFromSettings(map[string]string{"RELAY_PORT": "14223"}, true, false)
			f = firewallProposal(&f, nil, relay)
			if _, err := planBootFile(savedFile{}, &f, nil); err == nil || !strings.Contains(err.Error(), "Neo Remote relay · 14223") ||
				!slices.Equal(f.DockerBlocks, []dockerBinding{block}) {
				t.Fatalf("a reused relay port wasn't rejected with the Docker block intact: %+v, %v", f, err)
			}
			f.Relay = nil
			f.NAT = natPair{"lan0", "wan0"}
			f.Forwards = []portForward{{Listen: service, Target: netip.MustParseAddrPort("192.0.2.2:443")}}
			err := f.validate()
			if addr.Is4() && (err == nil || !strings.Contains(err.Error(), "port forward 14223/tcp")) ||
				addr.Is6() && err != nil {
				t.Fatalf("wrong result for IPv4 forward and Docker block %s: %v", block, err)
			}
		})
	}
}

func TestDockerBlockRejectsLiveAndTrialSSH(t *testing.T) {
	saved := defaults(22)
	saved.SSH = false
	for _, addr := range []netip.Addr{netip.IPv4Unspecified(), netip.IPv6Unspecified()} {
		for _, sshPort := range []uint16{2022, 2222} {
			f := saved
			block := dockerBinding{netip.AddrPortFrom(addr, sshPort), "tcp"}
			f.DockerBlocks = []dockerBinding{block}
			if !f.needsSSHPorts() || !f.touchesSSH(saved, []uint16{2022, 2222}) ||
				!saved.touchesSSH(f, []uint16{2022, 2222}) {
				t.Fatalf("changing %s did not trigger SSH protection", block)
			}
			err := checkRuntimeFirewall(&f, []uint16{2022, 2222}, nil)
			if err == nil || !strings.Contains(err.Error(), block.String()) || !strings.Contains(err.Error(), "SSH listener, trial port or active SSH transport") {
				t.Fatalf("runtime checks missed protected SSH on %s: %v", block, err)
			}
			f.DockerBlocks = []dockerBinding{{block.Host, "udp"}}
			if err := checkRuntimeFirewall(&f, []uint16{2022, 2222}, nil); err != nil {
				t.Fatalf("unrelated UDP block conflicted with TCP SSH: %v", err)
			}
		}
	}
}

func TestOrphanDockerBlockCannotBeReaddedFromDetail(t *testing.T) {
	binding := dockerBinding{netip.MustParseAddrPort("0.0.0.0:18080"), "tcp"}
	u := newUI(loginSession{}, nil)
	u.loaded = true
	u.draft = defaults(22)
	u.draft.DockerBlocks = []dockerBinding{binding}
	u.push(level{kind: "docker-port", key: binding.String(), sel: -1})
	s := u.screen()
	action := s.rows[s.sel]
	press(u, "enter", "enter")
	// A repeated action dispatched from an old screen must be harmless too.
	u.levelAction(action, true)
	s = u.screen()
	if len(u.draft.DockerBlocks) != 0 || s.sel != -1 ||
		!slices.ContainsFunc(s.rows, func(r row) bool { return strings.Contains(r.Text, "removed from the proposal") }) {
		t.Fatalf("repeated removal recreated an orphan block: %+v, %+v", u.draft.DockerBlocks, s)
	}
}

func TestDockerPublicationVerdict(t *testing.T) {
	for _, binding := range []string{"0.0.0.0:18080", "[::]:18080", "192.0.2.5:18080", "127.0.0.1:18080"} {
		addr := netip.MustParseAddrPort(binding)
		m := dockerMapping{dockerBinding{addr, "tcp"}, 80}
		u := &ui{}
		line, warning := u.dockerMappingText(dockerContainer{}, m)
		verdict := "published · may bypass host input"
		if addr.Addr().IsLoopback() {
			verdict = "local only"
		}
		if !strings.HasSuffix(line, verdict) || warning != addr.Addr().IsUnspecified() {
			t.Fatalf("wrong verdict or warning for %s: %q, %t", binding, line, warning)
		}
	}
}
