package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"
)

func TestFail2banHistoryRestoresPreInstallDropIn(t *testing.T) {
	before := fail2banService{Installed: true, Running: true, Enablement: "enabled"}
	present := savedFile{Present: true, Mode: 0640, Data: []byte("# exact archived bytes  \n[sshd]\nport = ssh\n")}
	for _, tt := range []struct {
		name        string
		file        savedFile
		service     *fail2banService
		wantService fail2banService
	}{
		{"present", present, &fail2banService{}, fail2banService{}},
		{"absent", savedFile{}, &fail2banService{}, fail2banService{}},
		{"file recorded without service state", present, nil, before},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := plan{
				Before: files{fail2banPath: {Present: true, Mode: 0644, Data: []byte("[sshd]\nport = 2223\n")}},
				After:  files{},
				Restore: &historyEntry{Fail2ban: tt.service,
					Files: files{fail2banPath: tt.file}},
			}
			if err := p.planFail2ban(before, fail2banRequest{}, loginSession{}, false); err != nil {
				t.Fatal(err)
			}
			if p.Fail2ban.After != tt.wantService || !reflect.DeepEqual(p.Fail2ban.Trial, tt.file) ||
				!reflect.DeepEqual(p.After[fail2banPath], tt.file) {
				t.Fatalf("restore did not retain the pre-install snapshot: %+v", p.Fail2ban)
			}
		})
	}
}

func TestFail2banPreInstallRollbackRestoresDropIn(t *testing.T) {
	if os.Getenv("NWALL_FAIL2BAN_ROLLBACK_HELPER") != "1" {
		if os.Getenv("NWALL_TEST_NETNS") != "1" {
			t.Skip("set NWALL_TEST_NETNS=1 to run fail2ban rollback in an isolated namespace")
		}
		work := t.TempDir()
		if err := os.WriteFile(filepath.Join(work, "systemctl"), []byte("#!/bin/sh\nexit 0\n"), 0700); err != nil {
			t.Fatal(err)
		}
		parent, err := os.Readlink("/proc/self/ns/mnt")
		if err != nil {
			t.Fatal(err)
		}
		binary, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("unshare", "-Urnm", "sh", "-euc", `
			mount -t tmpfs tmpfs /etc
			mount -t tmpfs tmpfs /run
			exec "$1" -test.run '^TestFail2banPreInstallRollbackRestoresDropIn$' -test.v
		`, "nwall-test", binary)
		cmd.Env = append(os.Environ(), "PATH="+work+":"+os.Getenv("PATH"),
			"NWALL_FAIL2BAN_ROLLBACK_HELPER=1", "NWALL_FAIL2BAN_PARENT_MNT="+parent)
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("isolated fail2ban rollback: %v\n%s", err, output)
		}
		return
	}
	ns, err := os.Readlink("/proc/self/ns/mnt")
	parent := os.Getenv("NWALL_FAIL2BAN_PARENT_MNT")
	if err != nil || parent == "" || ns == parent {
		t.Fatal("fail2ban rollback test needs a separate mount namespace")
	}
	trial := savedFile{Present: true, Mode: 0644, Data: []byte("[sshd]\nenabled = true\n")}
	prior := savedFile{Present: true, Mode: 0640, Data: []byte("# original  \n[sshd]\nport = ssh")}
	for _, tt := range []struct {
		name   string
		prior  savedFile
		atBoot bool
	}{{"timeout with file", prior, false}, {"reboot with file", prior, true},
		{"timeout without file", savedFile{}, false}, {"reboot without file", savedFile{}, true}} {
		t.Run(tt.name, func(t *testing.T) {
			if err := writeFail2banFile(trial); err != nil {
				t.Fatal(err)
			}
			p := pending{Before: files{fail2banPath: tt.prior}, Fail2ban: &fail2banChange{}}
			if err := p.rollbackFail2ban(tt.atBoot); err != nil {
				t.Fatal(err)
			}
			got, err := readFile(fail2banPath)
			if err != nil || !reflect.DeepEqual(got, tt.prior) {
				t.Fatalf("drop-in = %+v, want %+v (%v)", got, tt.prior, err)
			}
		})
	}
}

func TestFail2banHistorySSHMoveStagesBothPorts(t *testing.T) {
	running := fail2banService{Installed: true, Running: true, Enablement: "enabled"}
	live := savedFile{Present: true, Mode: 0644, Data: []byte("[sshd]\nenabled = true\nport = 2223\n")}
	for _, enabled := range []string{"true", "false"} {
		t.Run(enabled, func(t *testing.T) {
			archived := savedFile{Present: true, Mode: 0640, Data: []byte("# archived  \n[sshd]\nport = ssh\nenabled = " + enabled)}
			p := plan{
				Before: files{fail2banPath: live},
				After:  files{},
				Restore: &historyEntry{Fail2ban: &running,
					Files: files{fail2banPath: archived}},
				SSH: &sshChange{
					Before: sshSnapshot{Ports: []uint16{2223}},
					Trial:  sshSnapshot{Ports: []uint16{22, 2223}},
					After:  sshSnapshot{Ports: []uint16{22}},
				},
			}
			if err := p.planFail2ban(running, fail2banRequest{}, loginSession{}, true); err != nil {
				t.Fatal(err)
			}
			change := p.Fail2ban
			trial := string(change.Trial.Data)
			if !change.HistorySSHMove || !change.RestartSSHD ||
				!strings.Contains(trial, "port = 22,2223\n") || !strings.Contains(trial, "enabled = "+enabled+"\n") {
				t.Fatalf("incorrect trial (enabled = %s): %q", enabled, trial)
			}
			if !reflect.DeepEqual(p.After[fail2banPath], archived) ||
				!reflect.DeepEqual(p.Before[fail2banPath], live) {
				t.Fatal("the trial changed the saved confirm or rollback snapshot")
			}
			if !slices.Contains(p.Changes, "Rollback does not restore jails switched by hand at runtime.") {
				t.Fatal("preview omits the runtime rollback limitation")
			}
		})
	}
}

func TestFail2banJailStateDistinguishesRuntime(t *testing.T) {
	for _, tt := range []struct {
		name                        string
		enabled, active, read, live bool
		want                        string
	}{
		{"saved on, running off", true, false, true, true, "off !"},
		{"saved off, running on", false, true, true, true, "on !"},
		{"unavailable runtime", true, false, false, true, "?"},
		{"stopped service", true, false, false, false, "off !"},
		{"running normally", true, true, true, true, "on"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			u := testUI()
			u.view.Fail2ban = fail2banView{Service: &fail2banService{Installed: true, Running: tt.live}, RuntimeRead: tt.read}
			if got, _ := u.fail2banJailState(fail2banJail{Enabled: tt.enabled, Active: tt.active}); got != tt.want {
				t.Errorf("jail state = %q, want %q", got, tt.want)
			}
		})
	}
}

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
