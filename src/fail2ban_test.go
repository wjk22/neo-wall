package main

import (
	"slices"
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"
)

func TestFail2banDropInKeepsOtherSettings(t *testing.T) {
	original := savedFile{Present: true, Mode: 0600, Data: []byte(
		"# local settings\n[sshd]\nbackend = systemd\nport : 22\n\n[postfix]\nenabled = false\nlogpath = /var/log/mail.log\n")}
	edits := map[string]map[string]string{
		"sshd":    {"port": fail2banPorts([]uint16{2223, 22, 2223})},
		"postfix": {"enabled": "true"},
	}
	updated, err := editFail2banFile(original, edits)
	if err != nil {
		t.Fatal(err)
	}
	for _, keep := range []string{"# local settings", "backend = systemd", "port = 22,2223",
		"logpath = /var/log/mail.log", "enabled = true"} {
		if !strings.Contains(string(updated.Data), keep) {
			t.Errorf("missing %q in:\n%s", keep, updated.Data)
		}
	}
	if updated.Mode != original.Mode || strings.Contains(string(updated.Data), "port :") ||
		strings.Contains(string(updated.Data), "enabled = false") {
		t.Fatalf("unexpected replacement: %#v", updated)
	}
}

func TestFail2banJailAndAddressNavigation(t *testing.T) {
	u := testUI()
	u.tab = tabFail2ban
	u.width, u.height = 80, 24
	banned := 1
	u.view.Fail2ban = fail2banView{
		Service: &fail2banService{Installed: true, Running: true}, Version: "1.1.0", RuntimeRead: true,
		Jails: []fail2banJail{
			{Name: "sshd", Enabled: true, Active: true, Journal: true, Count: &banned,
				Bans:     []fail2banBan{{Address: "192.0.2.9", Start: "2026-12-02 12:00:00", End: "2026-12-02 13:00:00"}},
				Settings: map[string]fail2banSetting{"backend": {Value: "systemd", File: fail2banPath}},
				Retries:  5, Findtime: 600, Bantime: 3600, Actions: []string{"nftables"}},
			{Name: "postfix", Missing: []string{"/var/log/mail.log"}},
		},
	}
	view := ansi.Strip(u.View().Content)
	for _, text := range []string{"installed · running · 1.1.0 · actions: nftables", "5 fails / 10 min → 1 h", "⚠ missing"} {
		if !strings.Contains(view, text) {
			t.Errorf("fail2ban list did not show %q", text)
		}
	}
	goTo(t, u, "sshd")
	press(u, "space")
	if enabled, staged := u.fail2ban.Jails["sshd"]; enabled || !staged || u.draftChanges() != 1 {
		t.Fatal("Space did not stage one jail disable")
	}
	press(u, "space", "right")
	if u.kind() != "fail2ban-jail" || u.draftChanges() != 0 {
		t.Fatal("right should open the jail without staging changes")
	}
	rows := u.screen().rows
	if !slices.ContainsFunc(rows, func(r row) bool { return strings.Contains(rowText(r), fail2banPath) }) {
		t.Fatal("jail settings did not show their source file")
	}
	goTo(t, u, "192.0.2.9")
	press(u, "right")
	if u.kind() != "fail2ban-ban" || !strings.Contains(ansi.Strip(u.View().Content), "ends 2026-12-02 13:00:00") {
		t.Fatal("right did not open the ban and show its expiration")
	}
	press(u, "left", "esc")
	if u.kind() != "" || u.tab != tabFail2ban {
		t.Fatal("back navigation did not return to the jail list")
	}
}
