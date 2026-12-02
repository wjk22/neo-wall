package main

import (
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
	if closed.Relay[0].Enabled || !strings.Contains(closed.render(nil), "tcp dport 14223 jump drop_port") {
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
	if warning || !strings.Contains(line, "Neo Remote relay · 14223") {
		t.Fatalf("incorrect public mapping: %q, warning=%v", line, warning)
	}
	withCaddy := relayFromSettings(settings, true, true)
	if len(withCaddy.Rules) != 3 || withCaddy.Rules[1].Number != 80 || withCaddy.Rules[2].Number != 443 {
		t.Fatalf("missing Caddy HTTP/HTTPS rules: %#v", withCaddy.Rules)
	}
}
