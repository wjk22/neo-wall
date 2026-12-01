package main

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
)

func TestDuoEnableRequiresRootKey(t *testing.T) {
	if os.Getenv("NWALL_DUO_KEY_HELPER") == "1" {
		testDuoRootKeyInNamespace(t)
		return
	}
	if os.Getenv("NWALL_TEST_NETNS") != "1" {
		t.Skip("set NWALL_TEST_NETNS=1 to test the Duo plan in isolated config and network namespaces")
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
		printf 'root:x:0:0:root:/root:/bin/sh\n' >/etc/passwd
		printf 'Include /etc/ssh/sshd_config.d/*.conf\n' >/etc/ssh/sshd_config
		printf '@include common-auth\n' >/etc/pam.d/sshd
		cat >/usr/sbin/sshd <<'SSHD'
#!/bin/sh
if test "$1" = -t; then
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
		exec "$1" -test.run '^TestDuoEnableRequiresRootKey$' -test.v
	`, "nwall-duo-key-test", os.Args[0])
	cmd.Env = append(os.Environ(), "NWALL_DUO_KEY_HELPER=1", "NWALL_PARENT_MNT="+mountNS)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("isolated SSH plan: %v\n%s", err, output)
	}
}

func testDuoRootKeyInNamespace(t *testing.T) {
	ns, err := os.Readlink("/proc/self/ns/mnt")
	if parent := os.Getenv("NWALL_PARENT_MNT"); err != nil || parent == "" || ns == parent {
		t.Fatal("Duo planning test needs a separate mount namespace")
	}
	creds := duoCredentials{strings.Repeat("K", 20), strings.Repeat("S", 40), "api-12345678.duosecurity.com"}
	for _, tt := range []struct {
		policy, name, want string
		withKey            bool
	}{
		{"yes", "allowed without key", "root must have a key in authorized_keys before enabling Duo", false},
		{"prohibit-password", "keys-only without key", "root must have a key in authorized_keys before enabling Duo", false},
		{"no", "disabled without key", "/usr/sbin/sshd: candidate validation reached", false},
		{"yes", "allowed with key", "/usr/sbin/sshd: candidate validation reached", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("NWALL_TEST_ROOT_POLICY", tt.policy)
			if tt.withKey {
				if _, err := run(nil, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", "/etc/ssh/test-key"); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename("/etc/ssh/test-key.pub", "/etc/ssh/test-root-keys"); err != nil {
					t.Fatal(err)
				}
			}
			p, err := newSSHPlan(sshRequest{Duo: &creds}, loginSession{})
			if p.SSH != nil || err == nil || err.Error() != tt.want {
				t.Fatalf("Duo plan error = %v, want %q", err, tt.want)
			}
		})
	}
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
	_, lines, _, _ := u.modalView()
	if string(u.buffer) != secret || !strings.Contains(lines[0], strings.Repeat("•", 40)) ||
		strings.Contains(lines[0], secret) {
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
