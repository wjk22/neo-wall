package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
)

func TestRootSSHChangesRequireKeyOrSudo(t *testing.T) {
	if os.Getenv("NWALL_ROOT_ACCESS_HELPER") == "1" {
		testRootSSHChangesInNamespace(t)
		return
	}
	if os.Getenv("NWALL_TEST_NETNS") != "1" {
		t.Skip("set NWALL_TEST_NETNS=1 to test SSH plans in isolated config and network namespaces")
	}
	mountNS, err := os.Readlink("/proc/self/ns/mnt")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("unshare", "-Urnm", "sh", "-euc", `
		mount --make-rprivate /
		mount -t tmpfs tmpfs /etc
		mount -t tmpfs tmpfs /run
		mount -t tmpfs tmpfs /usr/sbin
		export PATH=/usr/sbin:/usr/bin:/bin
		mkdir -p /etc/ssh/sshd_config.d /etc/pam.d
		printf 'root:x:0:0:root:/root:/bin/sh\noperator:x:1001:1001:Operator:/home/operator:/bin/sh\n' >/etc/passwd
		printf 'Include /etc/ssh/sshd_config.d/*.conf\n' >/etc/ssh/sshd_config
		printf '@include common-auth\n' >/etc/pam.d/sshd
		cat >/usr/sbin/sshd <<'SSHD'
#!/bin/sh
if test "$1" = -t; then
	dropin=$(sed -n 's/^Include "\(.*\)"$/\1/p' "$3")
	cp "$dropin" /run/test-sshd-candidate || exit 1
	printf 'candidate validation reached\n' >&2
	exit 1
fi
printf 'permitrootlogin %s\nauthorizedkeysfile /etc/ssh/test-root-keys\n' "$NWALL_TEST_ROOT_POLICY"
SSHD
		cat >/usr/sbin/systemctl <<'SYSTEMCTL'
#!/bin/sh
case "$1/$2" in
	is-active/--quiet) test "$3" = ssh.socket ;;
	show/--property=Listen) printf '[::]:22 (Stream)\n' ;;
	show/--property=Accept) printf 'no\n' ;;
	show/-p) printf 'KillMode=process\nExecStop=\nExecStopPost=\n' ;;
	*) exit 1 ;;
esac
SYSTEMCTL
		chmod +x /usr/sbin/sshd /usr/sbin/systemctl
		exec "$1" -test.run '^TestRootSSHChangesRequireKeyOrSudo$' -test.v
	`, "nwall-root-access-test", os.Args[0])
	cmd.Env = append(os.Environ(), "NWALL_ROOT_ACCESS_HELPER=1", "NWALL_PARENT_MNT="+mountNS)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("isolated SSH plan: %v\n%s", err, output)
	}
}

func testRootSSHChangesInNamespace(t *testing.T) {
	ns, err := os.Readlink("/proc/self/ns/mnt")
	if parent := os.Getenv("NWALL_PARENT_MNT"); err != nil || parent == "" || ns == parent {
		t.Fatal("SSH planning test needs a separate mount namespace")
	}
	const keyPath = "/etc/ssh/test-root-keys"
	const candidatePath = "/run/test-sshd-candidate"
	if _, err := run(nil, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", "/etc/ssh/test-key"); err != nil {
		t.Fatal(err)
	}
	key, err := os.ReadFile("/etc/ssh/test-key.pub")
	if err != nil {
		t.Fatal(err)
	}
	creds := duoCredentials{strings.Repeat("K", 20), strings.Repeat("S", 40), "api-12345678.duosecurity.com"}
	keysOnly := true
	for _, tt := range []struct {
		name, policy, uid, user   string
		withKey, allowed, duoOnly bool
	}{
		{name: "direct root without key", policy: "yes"},
		{name: "already keys-only without key", policy: "prohibit-password"},
		{name: "sudo by root without key", policy: "yes", uid: "0", user: "root"},
		{name: "mismatched sudo identity without key", policy: "yes", uid: "1001", user: "someone-else"},
		{name: "non-root sudo without key", policy: "yes", uid: "1001", user: "operator", allowed: true},
		{name: "direct root with key", policy: "yes", withKey: true, allowed: true},
		{name: "already disabled without key or sudo", policy: "no", duoOnly: true},
		{name: "already disabled with key", policy: "no", withKey: true, allowed: true},
		{name: "already disabled with sudo", policy: "no", uid: "1001", user: "operator", allowed: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("NWALL_TEST_ROOT_POLICY", tt.policy)
			t.Setenv("SUDO_UID", tt.uid)
			t.Setenv("SUDO_USER", tt.user)
			if tt.withKey {
				if err := os.WriteFile(keyPath, key, 0600); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					if err := os.Remove(keyPath); err != nil {
						t.Error(err)
					}
				})
			}
			duoRootPolicy := "no"
			if tt.withKey && tt.policy != "no" {
				duoRootPolicy = "yes"
			}
			for _, action := range []struct {
				name, rootPolicy string
				request          sshRequest
			}{
				{"keys-only", "prohibit-password", sshRequest{RootKeys: &keysOnly}},
				{"Duo", duoRootPolicy, sshRequest{Duo: &creds}},
			} {
				t.Run(action.name, func(t *testing.T) {
					if err := os.Remove(candidatePath); err != nil && !errors.Is(err, os.ErrNotExist) {
						t.Fatal(err)
					}
					_, err := newSSHPlan(action.request, loginSession{})
					if !tt.allowed && !(tt.duoOnly && action.request.Duo != nil) {
						const message = "root needs a key in authorized_keys or a non-root admin running nwall via sudo"
						if err == nil || err.Error() != message {
							t.Fatalf("plan error = %v, want %q", err, message)
						}
						return
					}
					if err == nil || !strings.Contains(err.Error(), "candidate validation reached") {
						t.Fatalf("plan did not reach candidate validation: %v", err)
					}
					dropin, err := os.ReadFile(candidatePath)
					if err != nil {
						t.Fatal(err)
					}
					if want := "\nPermitRootLogin " + action.rootPolicy + "\n"; !bytes.Contains(dropin, []byte(want)) {
						t.Fatalf("candidate lacks %q:\n%s", want, dropin)
					}
					if action.request.Duo != nil && tt.policy == "yes" && !tt.withKey {
						settings, err := parseSSHSettings(savedFile{Present: true, Data: dropin})
						if err != nil {
							t.Fatal(err)
						}
						settings.Duo = ""
						if off := renderSSHDropin(settings, true); !bytes.Contains(off.Data, []byte("\nPermitRootLogin prohibit-password\n")) {
							t.Fatal("turning Duo off would restore root passwords")
						}
					}
				})
			}
		})
	}
	t.Run("SSH view reports sudo access", func(t *testing.T) {
		t.Setenv("NWALL_TEST_ROOT_POLICY", "prohibit-password")
		t.Setenv("SUDO_UID", "1001")
		t.Setenv("SUDO_USER", "operator")
		view := inspectSSH()
		if view.Root != "no SSH login (no key)" || view.RootAdmin != "operator" || realUser() != "operator" {
			t.Fatalf("root status = %q, sudo admin = %q, view error = %q", view.Root, view.RootAdmin, view.Error)
		}
	})
}

func TestSSHKeysOnlyIncludesEffectiveCloudPolicy(t *testing.T) {
	config := map[string][]string{
		"authenticationmethods":        {"any"},
		"pubkeyauthentication":         {"yes"},
		"passwordauthentication":       {"no"},
		"kbdinteractiveauthentication": {"no"},
	}
	if !sshKeysOnly(config) {
		t.Fatal("Duo setup would not recognize the cloud image's keys-only policy")
	}
	config["authenticationmethods"] = []string{"publickey,password"}
	if sshKeysOnly(config) {
		t.Fatal("a policy that requires a password was recognized as keys-only")
	}
}

func TestSSHDropinKeepsRootKeyOnlyWithDuo(t *testing.T) {
	on := true
	settings := sshSettings{Ports: []uint16{2223}, RootKeys: &on,
		Duo: "0123456789abcdef0123456789abcdef", DuoRoot: true}
	dropin := renderSSHDropin(settings, false)
	settings.AllKeys = &on
	global := string(renderSSHDropin(settings, true).Data)
	for _, want := range []string{"# Allow keyboard-interactive for Duo.", "PermitRootLogin yes",
		"PasswordAuthentication no", "AuthenticationMethods publickey,keyboard-interactive:pam"} {
		if !strings.Contains(global, want) || !bytes.Contains(dropin.Data, []byte(want)) {
			t.Errorf("missing %q in Duo configuration", want)
		}
	}
	if strings.Contains(global, "\nPort ") ||
		!bytes.Contains(dropin.Data, []byte("\nPort 2223\n")) ||
		!bytes.Contains(dropin.Data, []byte("Match User root\n    AuthenticationMethods publickey,keyboard-interactive:pam\n    PAMServiceName "+sshdRootPAM+"\n")) {
		t.Fatal("Duo split policy or SSH activation was rendered incorrectly")
	}
	decoded, err := parseSSHSettings(dropin)
	if err != nil || decoded.Duo != settings.Duo || !slices.Equal(decoded.Ports, settings.Ports) {
		t.Fatalf("SSH marker round trip: %+v, %v", decoded, err)
	}
	dropin.Data = bytes.Replace(dropin.Data, []byte("PasswordAuthentication no"), []byte("PasswordAuthentication yes"), 1)
	if _, err := parseSSHSettings(dropin); err == nil {
		t.Fatal("edited SSH drop-in was accepted")
	}

	settings.Duo, settings.DuoRoot = "", false
	off := string(renderSSHDropin(settings, false).Data)
	if !strings.Contains(off, "PermitRootLogin prohibit-password") ||
		!strings.Contains(off, "KbdInteractiveAuthentication no") ||
		strings.Contains(off, "keyboard-interactive:pam") {
		t.Fatalf("invalid keys-only configuration after disabling Duo: %s", off)
	}
}

func TestSSHPAMWithDuoPreservesOriginal(t *testing.T) {
	original := savedFile{true, 0640, []byte("# auth stack\r\n@include common-auth\r\naccount required pam_nologin.so\r\n@include common-session")}
	on := true
	settings := sshSettings{Duo: "0123456789abcdef0123456789abcdef", DuoRoot: true}
	files, err := renderSSHPAM(original, settings, true)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(files.Data, []byte("@include common-auth\nauth requisite "+duoModule)) ||
		!bytes.Contains(files.Data, []byte("pam_duo.so conf="+duoConfigPath(settings.Duo))) ||
		!bytes.Contains(files.Data, []byte(rollbackBinary+" __duo-verified")) ||
		!bytes.HasSuffix(files.Data, []byte("account required pam_nologin.so\r\n@include common-session")) {
		t.Fatalf("incorrect trial stack: %q", files.Data)
	}
	root, err := renderSSHRootPAM(original, settings, true)
	if err != nil || bytes.Contains(root.Data, []byte("common-auth")) ||
		!bytes.Contains(root.Data, []byte("__duo-verified")) {
		t.Fatalf("the root PAM stack used a password module: %q, %v", root.Data, err)
	}
	settings.AllKeys = &on
	files, err = renderSSHPAM(original, settings, false)
	if err != nil || bytes.Contains(files.Data, []byte("common-auth")) || bytes.Contains(files.Data, []byte("__duo-verified")) {
		t.Fatalf("keys and Duo should leave only the Duo auth stack: %s, %v", files.Data, err)
	}
	settings.Duo = ""
	files, err = renderSSHPAM(original, settings, false)
	if err != nil || files.Mode != original.Mode || !bytes.Equal(files.Data, original.Data) {
		t.Fatal("disabling Duo changed the original PAM bytes or mode")
	}
	settings.Duo = "0123456789abcdef0123456789abcdef"
	extraAuth := original
	extraAuth.Data = append(bytes.Clone(extraAuth.Data), []byte("\nauth sufficient pam_permit.so\n")...)
	if _, err := renderSSHPAM(extraAuth, settings, false); err == nil {
		t.Fatal("a foreign PAM authentication rule could bypass Duo")
	}
}

func TestSSHMoveConfirmationUsesNewPort(t *testing.T) {
	p := &pending{ReadyTicks: 99, RequiresSSH: true, SSH: &sshChange{ConfirmPort: 2223}}
	oldPort := sshSession{Local: netip.MustParseAddrPort("192.0.2.1:22"),
		Peer: netip.MustParseAddrPort("192.0.2.5:55000"), Started: 100, Inode: "old-port"}
	newPort := oldPort
	newPort.Local = netip.MustParseAddrPort("192.0.2.1:2223")
	if canConfirm(p, nil) || canConfirm(p, &oldPort) || !canConfirm(p, &newPort) {
		t.Fatal("port moves must be confirmed from a fresh login on the new port")
	}
	f := defaults(2223)
	runtime, final := f.render(nil, 22), f.render(nil)
	if !strings.Contains(runtime, "tcp dport 22 jump accept_port") ||
		strings.Contains(final, "tcp dport 22 jump accept_port") ||
		!strings.Contains(final, "tcp dport 2223 jump accept_port") {
		t.Fatal("old and new SSH firewall ports were not staged and committed correctly")
	}
}

func TestDuoCredentialsStayOutOfPendingAndHistory(t *testing.T) {
	id := "0123456789abcdef0123456789abcdef"
	credentials := duoCredentials{strings.Repeat("K", 20), strings.Repeat("S", 40), "api-12345678.duosecurity.com"}
	data, err := credentials.config()
	if err != nil {
		t.Fatal(err)
	}
	snapshot := sshSnapshot{Files: files{sshdDropinPath: renderSSHDropin(sshSettings{Duo: id}, false)}}
	change := sshChange{NewCredential: id, credential: data, After: snapshot}
	for _, v := range []any{pending{SSH: &change}, historyEntry{SSH: &snapshot}} {
		raw, err := json.Marshal(v)
		if err != nil || bytes.Contains(raw, []byte(credentials.Secret)) ||
			bytes.Contains(raw, []byte(credentials.Integration)) || bytes.Contains(raw, []byte(credentials.Host)) {
			t.Fatalf("Duo credentials escaped into a saved record: %T, %v", v, err)
		}
	}
}

func TestDuoSecretPasteIsMasked(t *testing.T) {
	u := newUI(loginSession{}, nil)
	u.edit(row{ID: "duo-secret"}, "")
	secret := strings.Repeat("S", 40)
	u.Update(tea.PasteMsg{Content: secret + "\n"})
	line := u.screen().rows[0].Text
	if string(u.buffer) != secret || !strings.Contains(line, strings.Repeat("•", 40)) ||
		strings.Contains(line, secret) {
		t.Fatal("Duo secret paste was not stored and masked")
	}
}

func TestSSHConflictNamesSourceFile(t *testing.T) {
	on := true
	s := sshSettings{AllKeys: &on}
	conflicts := sshConflicts(s, false, []sshDirective{
		{"/etc/ssh/sshd_config.d/50-cloud-init.conf", "passwordauthentication", "yes", false},
		{"/etc/ssh/sshd_config", "challengeresponseauthentication", "no", false},
	})
	if len(conflicts) != 1 || !strings.Contains(conflicts[0], "50-cloud-init.conf") {
		t.Fatalf("unexpected conflicts: %v", conflicts)
	}
}
