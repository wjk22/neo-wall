package main

import (
	"net/netip"
	"slices"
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
		Tables: map[string]map[uint32]bool{"IPv4": {unix.RT_TABLE_MAIN: true}, "IPv6": {unix.RT_TABLE_MAIN: true}}}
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

func TestPBSFirewallPort(t *testing.T) {
	u := testUI()
	u.tab = tabFirewall
	const label = "Proxmox Backup · 8007"
	named := func() int {
		count := 0
		for _, r := range u.firewallRows() {
			if strings.Contains(rowText(r), label) {
				count++
			}
		}
		return count
	}
	if named() != 0 {
		t.Fatal("PBS entry appeared on ordinary Debian")
	}
	u.view.PBS = true
	if named() != 1 || slices.Contains(u.draft.Ports, pbsHTTPS) {
		t.Fatal("the named PBS port should start with no implicit allowance")
	}
	goTo(t, u, label)
	press(u, "space")
	if named() != 1 || !slices.Contains(u.draft.Ports, pbsHTTPS) {
		t.Fatal("Space should queue one TCP allowance under the PBS label")
	}
	press(u, "space")
	if slices.Contains(u.draft.Ports, pbsHTTPS) {
		t.Fatal("a second Space should remove the queued allowance")
	}

	u.view.Firewall.Ports = append([]port{pbsHTTPS}, u.view.Firewall.Ports...)
	u.draft.Ports = slices.Clone(u.view.Firewall.Ports)
	goTo(t, u, label)
	press(u, "space", "space")
	if !slices.Equal(u.draft.Ports, u.view.Firewall.Ports) {
		t.Fatal("two toggles should preserve the saved port order")
	}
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
	u.Update(tea.PasteMsg{Content: "8080/tcp 192.168.50.9:80 Web server"})
	press(u, "enter")
	goTo(t, u, "Web server")
	on := u.draft.Forwards[0]
	u.view.Firewall.Forwards = []portForward{on}
	press(u, "space")
	if n := u.draftChanges(); n != 1 || !u.draft.Forwards[0].Off || !strings.Contains(top(), "1 change") {
		t.Fatalf("disabling a forward counts %d: %+v", n, u.draft.Forwards)
	}
	r := u.screen().rows[u.screen().sel]
	if r.Palette != "dim" || !strings.Contains(rowText(r), "off") {
		t.Fatalf("disabled forward row: %+v", r)
	}
	press(u, "space")
	if n := u.draftChanges(); n != 0 || u.draft.Forwards[0] != on {
		t.Fatalf("re-enabling the forward counts %d: %+v", n, u.draft.Forwards)
	}
	u.view.Firewall.Forwards = nil
	press(u, "enter")
	goTo(t, u, "Remove this forward")
	press(u, "enter")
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
	for _, want := range []string{"203.0.113.7/24", "global (public address)", "fe80::1/64", "this link only",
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
		"203.0.113.7 · eth0 · via 203.0.113.1", "no VPN", "active · default deny on",
		"15 SSH connections at last refresh", "fail2ban", "unknown"} {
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

func TestVPNPerFamily(t *testing.T) {
	links := []netLink{{Index: 2, Name: "eth0", Up: true}, {Index: 5, Name: "wg0", Kind: "wireguard", Up: true}}
	cases := []struct {
		out  map[string]int
		ipv6 bool
		want string
	}{
		{map[string]int{"IPv4": 5, "IPv6": 2}, true, "wg0 up · IPv4 through VPN · IPv6 direct"},
		{map[string]int{"IPv4": 5, "IPv6": 5}, true, "wg0 up · IPv4 through VPN · IPv6 through VPN"},
		{map[string]int{"IPv4": 2, "IPv6": 0}, true, "wg0 up · IPv4 direct · IPv6 no route"},
		{map[string]int{"IPv4": -1, "IPv6": 2}, false, "wg0 up · IPv4 unknown · IPv6 off"},
	}
	for _, c := range cases {
		if got := (netState{Links: links, Out: c.out}).vpn(c.ipv6); got != c.want {
			t.Errorf("vpn() = %q, want %q", got, c.want)
		}
	}
	two := append(slices.Clone(links), netLink{Index: 7, Name: "tun0", Kind: "tun", Up: true})
	if got := (netState{Links: two, Out: map[string]int{"IPv4": 7, "IPv6": 2}}).vpn(true); got != "wg0, tun0 up · IPv4 through tun0 · IPv6 direct" {
		t.Errorf("two tunnels: %q", got)
	}
	links[1].Up = false
	if got := (netState{Links: links}).vpn(true); got != "no VPN" {
		t.Errorf("a VPN interface that is down shows %q", got)
	}
}

func TestRouteLookupFindsAnInterface(t *testing.T) {
	out, err := routeLookup(netip.MustParseAddr("127.0.0.1"))
	if err != nil || out <= 0 {
		t.Fatalf("lookup for 127.0.0.1 gave interface %d, %v", out, err)
	}
}

func TestStatusShowsRunningNotSaved(t *testing.T) {
	line := func(u *ui, label string) string {
		for _, l := range strings.Split(ansi.Strip(u.View().Content), "\n") {
			if strings.Contains(l, label) {
				return l
			}
		}
		return ""
	}
	u := testUI()
	u.view.Running = running{Loaded: true, Ports: []string{"443/tcp"}, NAT: natPair{"lan0", "eth0"}}
	if l := line(u, "Open ports"); !strings.Contains(l, "1 · 443/tcp") || strings.Contains(l, "differs") {
		t.Errorf("matching state: %q", l)
	}
	u.view.Running = running{}
	if l := line(u, "Open ports"); !strings.Contains(l, "none running · 1 port saved · not loaded (flushed)") {
		t.Errorf("flushed ports: %q", l)
	}
	if l := line(u, "NAT  "); !strings.Contains(l, "off · lan0 → eth0 saved · not loaded (flushed)") {
		t.Errorf("flushed NAT: %q", l)
	}
	u.view.Running = running{Loaded: true, Ports: []string{"443/tcp", "8443/tcp"}}
	if l := line(u, "Open ports"); !strings.Contains(l, "2 · 443/tcp, 8443/tcp · saved differs: 1 · 443/tcp") {
		t.Errorf("drifted ports: %q", l)
	}
	if l := line(u, "NAT  "); !strings.Contains(l, "off · saved differs: lan0 → eth0") {
		t.Errorf("drifted NAT: %q", l)
	}
	next := *u.view.Firewall
	next.Ports = append(next.Ports, port{"tcp", 8443})
	block, _ := managed(&next)
	u.view.Pending = &pending{Deadline: 1 << 62, After: files{configPath: {Present: true, Data: activeConfig(nil, block)}}}
	u.view.Running = running{Loaded: true, Ports: []string{"443/tcp"}}
	if l := line(u, "Open ports"); !strings.Contains(l, "1 · 443/tcp · pending apply") {
		t.Errorf("pending ports must show the loaded rules: %q", l)
	}
}

// Restoring the original from History: the trial has no nwall rules, either
// because there was no nftables.conf or because it had no nwall block.
func TestPendingRestoreOfOriginal(t *testing.T) {
	for name, after := range map[string]savedFile{
		"absent":   {},
		"no block": {Present: true, Mode: 0644, Data: []byte("#!/usr/sbin/nft -f\nflush ruleset\n")},
	} {
		u := testUI()
		v := u.view
		v.Pending = &pending{Deadline: 1 << 62, After: files{configPath: after}}
		v.Running = running{}
		v.FirewallStatus = "nwall firewall inactive"
		u.Update(viewMsg{view: v, reloadSettings: true})
		text := ansi.Strip(u.View().Content)
		top := strings.SplitN(text, "\n", 2)[0]
		if u.live() != nil || u.draftChanges() != 0 || strings.Contains(top, "change") {
			t.Errorf("%s: pending restore counts %d changes: %q", name, u.draftChanges(), top)
		}
		for _, want := range []string{"none running · pending apply", "off · pending apply"} {
			if !strings.Contains(text, want) {
				t.Errorf("%s: Status lacks %q", name, want)
			}
		}
		if strings.Contains(text, "443/tcp") {
			t.Errorf("%s: Status shows the old saved port as running", name)
		}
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
	if text := ansi.Strip(u.View().Content); !strings.Contains(text, "nobody at last refresh") {
		t.Error("a port without connections does not say so")
	}
}

func TestChangesKeyAndApplyFromPreview(t *testing.T) {
	u := testUI()
	u.tab = tabFirewall
	press(u, "a")
	if u.busy {
		t.Fatal("a outside the preview started something")
	}
	goTo(t, u, "Allow ping")
	press(u, "space", "shift+right", "shift+right")
	goTo(t, u, "22/tcp")
	press(u, "enter")
	keys := ansi.Strip(u.View().Content)
	if !strings.Contains(keys, "v changes") {
		t.Fatal("the bottom bar does not offer v changes")
	}
	press(u, "v")
	if !u.busy {
		t.Fatal("v in a detail level did not open the change preview")
	}
	u.busy = false
	u.Update(planMsg{plan: plan{Summary: "Update", Changes: []string{"Disable the explicit ping allowance"}}})
	if u.kind() != "preview" || len(u.levels) != 2 {
		t.Fatalf("the preview did not open on top of the detail: %s", u.path())
	}
	if strings.Contains(ansi.Strip(u.View().Content), "v changes") {
		t.Fatal("the preview still offers v changes")
	}
	press(u, "d", "v")
	if u.kind() != "preview" {
		t.Fatalf("v in the diff went to %q", u.kind())
	}
	press(u, "a")
	if !u.busy || len(u.levels) != 0 {
		t.Fatal("a in the preview did not apply")
	}
}

func TestShortcutLettersAreLowercase(t *testing.T) {
	u := testUI()
	u.view.Pending = &pending{Deadline: 1 << 62}
	check := func() {
		for _, label := range strings.Split(u.screen().keys, " · ") {
			if len(label) > 1 && label[1] == ' ' && label[0] >= 'A' && label[0] <= 'Z' {
				t.Errorf("%s: shortcut %q is not lowercase", u.path(), label)
			}
		}
	}
	for range tabs {
		check()
		press(u, "down", "enter")
		check()
		press(u, "esc", "shift+right")
	}
	u.Update(planMsg{plan: plan{Summary: "Update"}})
	check()
	press(u, "?")
	for _, r := range u.screen().rows {
		if strings.Contains(r.Text, "A Apply") || strings.Contains(r.Text, "Q Quit") {
			t.Errorf("help shows an uppercase shortcut: %q", r.Text)
		}
	}
}

func TestPendingApplyCountsAsLive(t *testing.T) {
	u := testUI()
	next := *u.view.Firewall
	next.Ping = false
	block, err := managed(&next)
	if err != nil {
		t.Fatal(err)
	}
	pendingView := u.view
	pendingView.Pending = &pending{Deadline: 1 << 62, After: files{configPath: {Present: true, Mode: 0644, Data: activeConfig(nil, block)}}}
	u.Update(viewMsg{view: pendingView, reloadSettings: true})
	if u.draft.Ping || u.draftChanges() != 0 {
		t.Fatalf("during a pending apply the draft shows ping %v and %d changes", u.draft.Ping, u.draftChanges())
	}
}

func TestPolicyRoutesStayInTheirFamily(t *testing.T) {
	s := netState{Links: []netLink{{Index: 2, Name: "eth0"}, {Index: 5, Name: "wg0"}},
		Routes: []netRoute{{Family: "IPv4", Index: 5, Table: 51820}, {Family: "IPv6", Index: 5, Table: 51820}},
		Tables: map[string]map[uint32]bool{"IPv4": {unix.RT_TABLE_MAIN: true, 51820: true}, "IPv6": {unix.RT_TABLE_MAIN: true}}}
	routes := s.cardRoutes()["wg0"]
	if len(routes) != 1 || !strings.HasPrefix(routes[0], "IPv4 ") {
		t.Fatalf("an IPv4 rule's table marked other families: %q", routes)
	}
}

func TestStatusUsesTheLookupForAPolicyOnlyRoute(t *testing.T) {
	u := testUI()
	u.view.Net.Links = append(u.view.Net.Links, netLink{Index: 5, Name: "wg0", Kind: "wireguard", Up: true})
	u.view.Net.Routes = nil
	u.view.Net.Out = map[string]int{"IPv4": 5}
	u.view.Networks = append(u.view.Networks, nicView{Name: "wg0", State: "up", Addresses: []string{"10.66.0.2/24"}})
	text := ansi.Strip(u.View().Content)
	if !strings.Contains(text, "10.66.0.2 · wg0 · policy route") || !strings.Contains(text, "wg0 up · IPv4 through VPN") {
		t.Fatalf("policy-only default:\n%s", text)
	}
	u.view.ConnError = "Connections could not be read: denied"
	if text := ansi.Strip(u.View().Content); !strings.Contains(text, "Connected    unknown") {
		t.Fatalf("unreadable connections show as a number:\n%s", text)
	}
}
