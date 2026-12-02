package main

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"
	"golang.org/x/sys/unix"
)

func testUI() *ui {
	u := newUI(loginSession{}, nil)
	saved := firewall{Deny: true, SSH: true, SSHPort: 22, Ping: true,
		Ports: []port{{"tcp", 443}}, NAT: natPair{"lan0", "eth0"}}
	u.Update(viewMsg{reloadSettings: true, view: snapshot{
		Host: "nwall · test", FirewallStatus: "nwall firewall active · input drop", Firewall: &saved,
		IPv6: true, Forwarding: true,
		Networks: []nicView{
			{Name: "lo", State: "up", Addresses: []string{"127.0.0.1/8"}},
			{Name: "eth0", State: "up", Addresses: []string{"203.0.113.7/24", "fe80::1/64"},
				Routes: []string{"IPv4 · via 203.0.113.1 · DHCP · metric 200"}},
			{Name: "lan0", State: "up", Addresses: []string{"192.168.50.1/24"}},
			{Name: "wan1", State: "down"},
		},
		Ports: portView{Listeners: []listener{
			{Port: port{"tcp", 22}, Addr: netip.MustParseAddr("0.0.0.0"), Owner: "sshd (88)", Access: "Allowed by host firewall", Reason: "Allowed because rule nwall SSH matches."},
			{Port: port{"tcp", 22}, Addr: netip.MustParseAddr("::"), Owner: "sshd (88)", Access: "Blocked", Reason: "Blocked because nwall/input drops new traffic."},
			{Port: port{"tcp", 9100}, Addr: netip.MustParseAddr("0.0.0.0"), Owner: "a-very-long-process-name-that-does-not-fit (1234567)", Access: "Blocked"},
		}},
		SSH: sshView{Ports: []uint16{22}, Root: "keys only", Users: "password allowed", Login: "key or password",
			Conflicts: []string{"/etc/ssh/sshd_config.d/50-cloud-init.conf · passwordauthentication yes"}},
		History: []historyEntry{
			{ID: "20261201T235806.994070810Z", User: "root", Status: "confirmed", Summary: "Enable NAT", Time: time.Now()},
			{ID: "original", User: "root", Status: "original", Summary: "Untouched original", Time: time.Now()},
		},
	}})
	u.login.ssh = &sshSession{Local: netip.MustParseAddrPort("203.0.113.7:22"), Peer: netip.MustParseAddrPort("198.51.100.4:50000")}
	u.view.Net = netState{Links: []netLink{{Index: 2, Name: "eth0", Up: true}},
		Routes: []netRoute{{Family: "IPv4", Index: 2, Gateway: netip.MustParseAddr("203.0.113.1"), Table: unix.RT_TABLE_MAIN, Protocol: unix.RTPROT_DHCP}},
		Tables: map[uint32]bool{unix.RT_TABLE_MAIN: true}}
	u.view.FirewallStatus = "nwall firewall active · input drop"
	for i := range 15 {
		state, owner := "established", "sshd-session (900)"
		if i == 14 {
			state, owner = "time-wait", ""
		}
		u.view.Connections = append(u.view.Connections, connection{Port: port{"tcp", 22},
			Local: netip.MustParseAddrPort("203.0.113.7:22"), Remote: netip.AddrPortFrom(netip.MustParseAddr("203.0.113.9"), uint16(40000+i)),
			State: state, Owner: owner})
	}
	u.view.Connections = append(u.view.Connections, connection{Port: port{"tcp", 22}, Local: u.login.ssh.Local,
		Remote: u.login.ssh.Peer, State: "established", Owner: "sshd-session (901)"})
	u.history["20261201T235806.994070810Z"] = historyDetail{changes: []string{"NAT on: lan0 → eth0"}, diff: "+x\n"}
	u.sshDetail["users"] = []row{{Text: "PasswordAuthentication", Info: true}}
	return u
}

func press(u *ui, keys ...string) {
	codes := map[string]rune{"up": tea.KeyUp, "down": tea.KeyDown, "left": tea.KeyLeft, "right": tea.KeyRight,
		"enter": tea.KeyEnter, "esc": tea.KeyEscape, "tab": tea.KeyTab, "space": tea.KeySpace}
	for _, key := range keys {
		var k tea.Key
		switch {
		case strings.HasPrefix(key, "shift+"):
			k = tea.Key{Code: codes[strings.TrimPrefix(key, "shift+")], Mod: tea.ModShift}
		case codes[key] != 0:
			k = tea.Key{Code: codes[key]}
		default:
			k = tea.Key{Code: rune(key[0]), Text: key}
		}
		u.Update(tea.KeyPressMsg(k))
	}
}

// goTo selects the row whose text contains label, using only ↑ and ↓.
func goTo(t *testing.T, u *ui, label string) {
	t.Helper()
	s := u.screen()
	for i, r := range s.rows {
		if !r.Info && strings.Contains(rowText(r), label) {
			for u.screen().sel > i {
				press(u, "up")
			}
			for u.screen().sel < i {
				press(u, "down")
			}
			return
		}
	}
	t.Fatalf("no row %q in %s", label, u.path())
}

func rowText(r row) string {
	text := r.Text
	for _, c := range r.Cells {
		text += " " + c.text
	}
	return text
}

func TestEveryLevelReachableWithArrowsEnterAndEsc(t *testing.T) {
	u := testUI()
	saved := u.draft
	cases := []struct {
		tab         int
		row, action string
		kind        string
	}{
		{tabFirewall, "Open port", "", "open-port"},
		{tabFirewall, "Open port", "Change", "edit"},
		{tabFirewall, "SSH source", "", "edit"},
		{tabFirewall, "Lock the firewall", "", "lock"},
		{tabNetwork, "lan0", "", "nic"},
		{tabNetwork, "NAT", "", "nat"},
		{tabNetwork, "NAT", "from", "nat-pick"},
		{tabPorts, "22/tcp", "", "port"},
		{tabSSH, "All users", "", "ssh"},
		{tabSSH, "SSH ports", "Move SSH", "edit"},
		{tabHistory, "Enable NAT", "", "history"},
		{tabHistory, "Enable NAT", "Show the diff", "history-diff"},
	}
	for _, c := range cases {
		for u.tab != c.tab {
			press(u, "left")
			if !u.tabFocus {
				t.Fatal("← in a list did not reach the tab bar")
			}
			press(u, "right", "down")
		}
		goTo(t, u, c.row)
		press(u, "enter")
		if c.action != "" {
			goTo(t, u, c.action)
			press(u, "enter")
		}
		if u.kind() != c.kind {
			t.Fatalf("%s › %s › %s reached %q, want %q", tabs[c.tab], c.row, c.action, u.kind(), c.kind)
		}
		for len(u.levels) > 0 {
			depth := len(u.levels)
			press(u, "esc")
			if len(u.levels) != depth-1 {
				t.Fatalf("Esc from %s left %d levels, want %d", u.path(), len(u.levels), depth-1)
			}
		}
	}
	if u.draftChanges() != 0 || u.draft.SSHSource != saved.SSHSource || u.draft.NAT != saved.NAT {
		t.Fatal("going in and out with Esc changed the draft")
	}
}

func TestPreviewDiffAndConfirmWithArrows(t *testing.T) {
	u := testUI()
	u.Update(planMsg{plan: plan{Summary: "Update", Changes: []string{"Allow ping"}}})
	if s := u.screen(); u.kind() != "preview" || s.rows[s.sel].ID != "apply-now" {
		t.Fatal("the preview does not start on Apply")
	}
	press(u, "down", "right")
	if u.kind() != "diff" {
		t.Fatalf("→ on Show the diff reached %q", u.kind())
	}
	press(u, "left", "left")
	if u.kind() != "" {
		t.Fatalf("← did not go back to the list, at %q", u.kind())
	}
	u.view.Pending = &pending{Deadline: 1 << 62}
	goTo(t, u, "Apply pending")
	press(u, "enter")
	if u.kind() != "confirm" {
		t.Fatalf("the pending row opened %q, want confirm", u.kind())
	}
}

func TestTabSwitching(t *testing.T) {
	u := testUI()
	if u.tab != tabStatus {
		t.Fatalf("nwall opens on %s, not Status", tabs[u.tab])
	}
	press(u, "shift+right", "down", "enter")
	press(u, "shift+right")
	if u.tab != tabNetwork || len(u.levels) != 0 || u.tabFocus {
		t.Fatal("Shift+→ did not land on the next tab's list")
	}
	press(u, "tab", "tab")
	if u.tab != tabSSH {
		t.Fatalf("Tab reached %s", tabs[u.tab])
	}
	press(u, "shift+tab", "shift+left")
	if u.tab != tabNetwork {
		t.Fatalf("Shift+Tab and Shift+← reached %s", tabs[u.tab])
	}
	press(u, "shift+left", "shift+left")
	if u.tab != tabStatus {
		t.Fatalf("Shift+← reached %s", tabs[u.tab])
	}
	press(u, "left", "left")
	if u.tab != tabHistory || !u.tabFocus {
		t.Fatal("← on the tab bar did not wrap to the last tab")
	}
	press(u, "down")
	if u.tabFocus {
		t.Fatal("↓ on the tab bar did not open the list")
	}
}

func TestChangesCountMatchesPreview(t *testing.T) {
	u := testUI()
	u.tab = tabFirewall
	top := func() string { return ansi.Strip(strings.SplitN(u.View().Content, "\n", 2)[0]) }
	if strings.Contains(top(), "change") {
		t.Fatal("a fresh draft shows changes")
	}
	goTo(t, u, "Allow ping")
	press(u, "space")
	if n := u.draftChanges(); n != 1 || !strings.Contains(top(), "1 change") {
		t.Fatalf("one toggle counts %d: %q", n, top())
	}
	goTo(t, u, "Open port")
	press(u, "space")
	press(u, "shift+right")
	goTo(t, u, "IPv6")
	press(u, "enter")
	if n := u.draftChanges(); n != 3 || !strings.Contains(top(), "3 changes") {
		t.Fatalf("three changes count %d: %q", n, top())
	}
	if !strings.Contains(u.View().Content, "\x1b[1;") {
		t.Fatal("the counter is not bold")
	}
	press(u, "enter", "shift+left")
	goTo(t, u, "Add open port")
	press(u, "enter")
	u.Update(tea.PasteMsg{Content: "443"})
	press(u, "enter")
	goTo(t, u, "Allow ping")
	press(u, "enter")
	if n := u.draftChanges(); n != 0 || strings.Contains(top(), "change") {
		t.Fatalf("undoing every change still counts %d: %q", n, top())
	}
	goTo(t, u, "Add port forward")
	press(u, "enter")
	u.Update(tea.PasteMsg{Content: "8080/tcp 192.168.50.9:80"})
	press(u, "enter")
	goTo(t, u, "Port forward")
	press(u, "space")
	if n := u.draftChanges(); n != 0 {
		t.Fatalf("adding and removing a forward counts %d", n)
	}
}

func TestLayoutHoldsAt80x24AndWide(t *testing.T) {
	for _, size := range [][2]int{{80, 24}, {200, 50}} {
		u := testUI()
		u.Update(tea.WindowSizeMsg{Width: size[0], Height: size[1]})
		check := func() {
			lines := strings.Split(u.View().Content, "\n")
			if len(lines) > size[1] {
				t.Fatalf("%dx%d %s: %d lines", size[0], size[1], u.path(), len(lines))
			}
			for _, line := range lines {
				if w := ansi.StringWidth(line); w > size[0] {
					t.Fatalf("%dx%d %s: line is %d wide: %q", size[0], size[1], u.path(), w, ansi.Strip(line))
				}
			}
		}
		for range tabs {
			check()
			press(u, "down", "enter")
			check()
			press(u, "esc", "shift+right")
		}
		u.tab = tabPorts
		lines := strings.Split(ansi.Strip(u.View().Content), "\n")
		column := -1
		for _, line := range lines {
			for _, word := range []string{"allowed", "blocked", "mixed"} {
				if i := strings.Index(line, word); i >= 0 && strings.Contains(line, "/tcp") {
					i = ansi.StringWidth(line[:i])
					if column >= 0 && i != column {
						t.Fatalf("%dx%d: verdict column moved from %d to %d", size[0], size[1], column, i)
					}
					column = i
				}
			}
		}
		if column < 0 || size[0] == 80 && !strings.Contains(strings.Join(lines, "\n"), "…") {
			t.Fatalf("%dx%d: no verdict column or no truncation with …", size[0], size[1])
		}
	}
}

func TestPortDetailShowsEachFamily(t *testing.T) {
	u := testUI()
	u.tab = tabPorts
	goTo(t, u, "22/tcp")
	press(u, "enter")
	text := ansi.Strip(u.View().Content)
	for _, want := range []string{"IPv4          allowed", "IPv6          blocked", "Verdict       mixed", "since last reload"} {
		if !strings.Contains(text, want) {
			t.Errorf("port detail lacks %q", want)
		}
	}
}

func TestSSHRootRowShowsSudoAdmin(t *testing.T) {
	u := testUI()
	u.tab = tabSSH
	u.view.SSH.Root = "no SSH login (no key)"
	u.view.SSH.RootAdmin = "operator"
	u.view.SSH.Conflicts = []string{"/etc/ssh/sshd_config.d/cloud.conf · permitrootlogin yes"}
	for _, width := range []int{80, 200} {
		u.Update(tea.WindowSizeMsg{Width: width, Height: 24})
		rootRow := ""
		for _, line := range strings.Split(ansi.Strip(u.View().Content), "\n") {
			if strings.Contains(line, "Root login") {
				rootRow = line
				break
			}
		}
		if !strings.Contains(rootRow, "no SSH login (no key)") ||
			!strings.Contains(rootRow, "admin via sudo from operator") ||
			ansi.StringWidth(rootRow) > width || width == 200 && !strings.Contains(rootRow, "cloud.conf") {
			t.Fatalf("unexpected root row at %d columns: %q", width, rootRow)
		}
	}
}

func TestCardDetailShowsLabelsRoutesAndNAT(t *testing.T) {
	u := testUI()
	u.tab = tabNetwork
	goTo(t, u, "eth0")
	press(u, "enter")
	text := ansi.Strip(u.View().Content)
	for _, want := range []string{"203.0.113.7/24", "global, reachable from the internet", "fe80::1/64", "this link only",
		"Route       IPv4 · via 203.0.113.1 · DHCP", "IPv6 · no default route", "outside card of lan0 → eth0"} {
		if !strings.Contains(text, want) {
			t.Errorf("card detail lacks %q", want)
		}
	}
}

func TestRouteOrigin(t *testing.T) {
	for protocol, want := range map[uint8]string{unix.RTPROT_BOOT: "static", unix.RTPROT_STATIC: "static",
		unix.RTPROT_DHCP: "DHCP", unix.RTPROT_RA: "router advertisement", unix.RTPROT_KERNEL: "kernel", 186: "protocol 186"} {
		if got := routeOrigin(protocol); got != want {
			t.Errorf("routeOrigin(%d) = %q, want %q", protocol, got, want)
		}
	}
}

func TestStatusLinesOpenTheirTabs(t *testing.T) {
	u := testUI()
	text := ansi.Strip(u.View().Content)
	for _, want := range []string{"System", "Network", "Protection", "Access", "Neighbours",
		"203.0.113.7 · eth0 · via 203.0.113.1", "no VPN", "active · default deny on", "1 · 443/tcp", "lan0 → eth0",
		"15 SSH connections now", "coming"} {
		if !strings.Contains(text, want) {
			t.Errorf("Status lacks %q", want)
		}
	}
	for i, r := range u.screen().rows {
		if r.Info {
			continue
		}
		u = testUI()
		u.selections[tabStatus] = i
		press(u, "enter")
		if u.tab != r.Index || len(u.levels) != 0 || u.tabFocus {
			t.Errorf("Status line %q opened %s, want %s", rowText(r), tabs[u.tab], tabs[r.Index])
		}
	}
}

func TestVPNScope(t *testing.T) {
	links := []netLink{{Index: 2, Name: "eth0", Up: true}, {Index: 5, Name: "wg0", Kind: "wireguard", Up: true}}
	main := netRoute{Family: "IPv4", Index: 2, Table: unix.RT_TABLE_MAIN}
	cases := []struct {
		routes []netRoute
		tables []uint32
		want   string
	}{
		{[]netRoute{main}, nil, "wg0 up · split"},
		{[]netRoute{main, {Family: "IPv4", Index: 5, Table: 51820}}, []uint32{51820}, "wg0 up · all traffic"},
		{[]netRoute{main, {Family: "IPv4", Index: 5, Table: 51820}}, nil, "wg0 up · split"},
		{[]netRoute{main, {Family: "IPv4", Index: 5, DstLen: 1, Table: unix.RT_TABLE_MAIN},
			{Family: "IPv4", Index: 5, DstLen: 1, Table: unix.RT_TABLE_MAIN}}, nil, "wg0 up · all traffic"},
		{[]netRoute{main, {Family: "IPv4", Index: 5, DstLen: 24, Table: unix.RT_TABLE_MAIN}}, nil, "wg0 up · split"},
	}
	for _, c := range cases {
		s := netState{Links: links, Routes: c.routes, Tables: map[uint32]bool{unix.RT_TABLE_MAIN: true}}
		for _, table := range c.tables {
			s.Tables[table] = true
		}
		if got := s.vpn(); got != c.want {
			t.Errorf("vpn() = %q, want %q", got, c.want)
		}
	}
	links[1].Up = false
	if got := (netState{Links: links}).vpn(); got != "no VPN" {
		t.Errorf("a VPN interface that is down shows %q", got)
	}
}

func TestPortConnectionsGroupedByRemote(t *testing.T) {
	u := testUI()
	u.tab = tabPorts
	goTo(t, u, "22/tcp")
	if row := rowText(u.screen().rows[u.screen().sel]); !strings.Contains(row, " 15 ") {
		t.Errorf("the 22/tcp line does not count 15 established connections: %q", row)
	}
	press(u, "enter")
	text := ansi.Strip(u.View().Content)
	for _, want := range []string{"203.0.113.9", "  15  14 established, 1 time-wait · sshd-session ×14",
		"198.51.100.4", "your session · 1 established"} {
		if !strings.Contains(text, want) {
			t.Errorf("port detail lacks %q:\n%s", want, text)
		}
	}
	u.view.Connections = nil
	if text := ansi.Strip(u.View().Content); !strings.Contains(text, "nobody right now") {
		t.Error("a port without connections does not say so")
	}
}
