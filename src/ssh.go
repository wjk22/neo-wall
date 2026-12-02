package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
)

const (
	sshdPath        = "/usr/sbin/sshd"
	sshdConfigPath  = "/etc/ssh/sshd_config"
	sshdDropinPath  = "/etc/ssh/sshd_config.d/01-nwall.conf"
	sshdPAMPath     = "/etc/pam.d/sshd"
	sshdRootPAM     = "nwall-ssh-root"
	sshdRootPAMPath = "/etc/pam.d/" + sshdRootPAM
	sshSocketPath   = "/etc/systemd/system/ssh.socket.d/90-nwall.conf"
	sshOriginalPath = statePath + "/ssh-original.json"
	sshMarker       = "# nwall ssh "
)

var sshPaths = []string{sshPAMBackupPath, sshdRootPAMPath, sshdPAMPath, sshdDropinPath, sshSocketPath}

type sshSettings struct {
	Ports             []uint16
	RootKeys, AllKeys *bool
	Duo               string
	DuoRoot           bool
}

type sshSnapshot struct {
	Files    files
	Ports    []uint16
	Bindings []string
	Socket   bool
}

type sshChange struct {
	Before, Trial, After sshSnapshot
	ConfirmPort          uint16
	RequireDuo           bool
	DuoEnabled           bool
	NewCredential        string
	credential           []byte
}

type sshRequest struct {
	Fail2ban          fail2banRequest
	Port              uint16
	RootKeys, AllKeys *bool
	Duo               *duoCredentials
	DisableDuo        bool
}

type sshView struct {
	Ports                     []uint16
	Socket, RootKeys, AllKeys bool
	Duo, ManagedDuo           bool
	Root, Users, Login, Error string
	RootAdmin                 string
	Conflicts                 []string
}

func readSSHFiles() (files, error) {
	out := make(files, len(sshPaths))
	for _, path := range sshPaths {
		f, err := readFile(path)
		if err != nil {
			return nil, err
		}
		out[path] = f
	}
	return out, nil
}

func writeSSHFiles(next, previous files) error {
	for _, path := range sshPaths {
		if reflect.DeepEqual(next[path], previous[path]) {
			continue
		}
		f := next[path]
		if f.Present {
			if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
				return err
			}
		} else if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err := f.write(path); err != nil {
			return err
		}
	}
	return nil
}

func parseSSHSettings(file savedFile) (sshSettings, error) {
	var settings sshSettings
	if !file.Present {
		return settings, nil
	}
	line, body, _ := bytes.Cut(file.Data, []byte("\n"))
	marker, marked := bytes.CutPrefix(line, []byte(sshMarker))
	digest, encoded, found := bytes.Cut(marker, []byte(" "))
	if !marked || !found {
		return settings, errors.New("nwall cannot manage the existing " + sshdDropinPath)
	}
	signed := append(append(bytes.Clone(encoded), '\n'), body...)
	if string(digest) != fmt.Sprintf("%x", sha256.Sum256(signed)) || json.Unmarshal(encoded, &settings) != nil ||
		settings.Duo != "" && !validDuoID(settings.Duo) {
		return settings, errors.New("the nwall SSH drop-in was edited")
	}
	return settings, nil
}

func yes(setting *bool) bool {
	return setting != nil && *setting
}

func renderSSHDropin(s sshSettings, socket bool) savedFile {
	var b strings.Builder
	if !socket {
		for _, port := range s.Ports {
			fmt.Fprintf(&b, "Port %d\n", port)
		}
	}
	rootKeys, allKeys := yes(s.RootKeys), yes(s.AllKeys)
	if s.Duo != "" {
		b.WriteString("UsePAM yes\nUseDNS no\nPasswordAuthentication no\nKbdInteractiveAuthentication yes\n")
		if s.DuoRoot || allKeys {
			b.WriteString("PubkeyAuthentication yes\n")
		}
		if s.DuoRoot {
			b.WriteString("# Allow keyboard-interactive for Duo. Root still requires a public key and PAM skips password authentication for root.\nPermitRootLogin yes\n")
		} else {
			b.WriteString("PermitRootLogin no\n")
		}
		if allKeys {
			b.WriteString("AuthenticationMethods publickey,keyboard-interactive:pam\n")
		} else {
			b.WriteString("AuthenticationMethods keyboard-interactive:pam\n")
			if s.DuoRoot {
				b.WriteString("\nMatch User root\n    AuthenticationMethods publickey,keyboard-interactive:pam\n")
				b.WriteString("    PAMServiceName " + sshdRootPAM + "\n")
			}
		}
	} else {
		if s.RootKeys != nil {
			value := "yes"
			if rootKeys {
				value = "prohibit-password"
			}
			fmt.Fprintf(&b, "PermitRootLogin %s\n", value)
		}
		if s.AllKeys != nil {
			b.WriteString("KbdInteractiveAuthentication no\n")
			if allKeys {
				b.WriteString("PubkeyAuthentication yes\nPasswordAuthentication no\nAuthenticationMethods publickey\n")
			} else {
				b.WriteString("PasswordAuthentication yes\nAuthenticationMethods any\n")
			}
		}
	}
	encoded, _ := json.Marshal(s)
	body := b.String()
	digest := sha256.Sum256([]byte(string(encoded) + "\n" + body))
	return savedFile{true, 0644, fmt.Appendf(nil, "%s%x %s\n%s", sshMarker, digest, encoded, body)}
}

func renderSSHPAM(original savedFile, s sshSettings, verify bool) (savedFile, error) {
	if s.Duo == "" {
		return original, nil
	}
	if !original.Present {
		return savedFile{}, errors.New("Debian's /etc/pam.d/sshd is missing")
	}
	lines := strings.Split(string(original.Data), "\n")
	auth := -1
	for i, line := range lines {
		fields := sshFields(line)
		if len(fields) == 0 {
			continue
		}
		if slices.Equal(fields, []string{"@include", "common-auth"}) && auth == -1 {
			auth = i
		} else if strings.TrimPrefix(fields[0], "-") == "auth" || fields[0] == "@include" &&
			(len(fields) != 2 || !slices.Contains([]string{"common-account", "common-session", "common-password"}, fields[1])) {
			return savedFile{}, errors.New("Duo requires Debian's common-auth entry in /etc/pam.d/sshd")
		}
	}
	if auth == -1 {
		return savedFile{}, errors.New("Duo requires Debian's common-auth entry in /etc/pam.d/sshd")
	}
	var b strings.Builder
	if !yes(s.AllKeys) {
		b.WriteString("@include common-auth\n")
	}
	fmt.Fprintf(&b, "auth requisite %s conf=%s", duoModule, duoConfigPath(s.Duo))
	if verify {
		fmt.Fprintf(&b, "\nauth requisite pam_exec.so quiet seteuid %s __duo-verified", rollbackBinary)
	}
	lines[auth] = b.String()
	original.Data = []byte(strings.Join(lines, "\n"))
	return original, nil
}

func renderSSHRootPAM(original savedFile, s sshSettings, verify bool) (savedFile, error) {
	if s.Duo == "" || !s.DuoRoot || yes(s.AllKeys) {
		return savedFile{}, nil
	}
	keys := true
	s.AllKeys = &keys
	return renderSSHPAM(original, s, verify)
}

func sshFields(line string) []string {
	text, _, _ := strings.Cut(line, "#")
	return strings.Fields(text)
}

func pamHasDuo(file savedFile) bool {
	for _, line := range strings.Split(string(file.Data), "\n") {
		if slices.ContainsFunc(sshFields(line), func(field string) bool { return filepath.Base(field) == "pam_duo.so" }) {
			return true
		}
	}
	return false
}

func activeSSHMode() (bool, error) {
	if _, err := run(nil, "systemctl", "is-active", "--quiet", "ssh.socket"); err == nil {
		return true, nil
	}
	if _, err := run(nil, "systemctl", "is-active", "--quiet", "ssh.service"); err != nil {
		return false, errors.New("Debian's ssh.service and ssh.socket are inactive")
	}
	return false, nil
}

func sshSocketBindings() ([]string, error) {
	out, err := run(nil, "systemctl", "show", "--property=Listen", "--value", "ssh.socket")
	if err != nil {
		return nil, err
	}
	fields := strings.Fields(string(out))
	var addresses []string
	for i := 0; i+1 < len(fields); i += 2 {
		_, port, err := net.SplitHostPort(fields[i])
		if fields[i+1] != "(Stream)" || err != nil {
			return nil, errors.New("ssh.socket has a non-TCP or unrecognized listener")
		}
		if _, err := parsePort(port); err != nil {
			return nil, err
		}
		addresses = append(addresses, fields[i])
	}
	if len(addresses) == 0 || len(fields)%2 != 0 {
		return nil, errors.New("ssh.socket has no TCP listener")
	}
	return addresses, nil
}

func socketPorts(addresses []string) []uint16 {
	var ports []uint16
	for _, address := range addresses {
		_, raw, _ := net.SplitHostPort(address)
		port, _ := parsePort(raw)
		ports = append(ports, port.Number)
	}
	slices.Sort(ports)
	return slices.Compact(ports)
}

func renderSocket(bindings []string) savedFile {
	return savedFile{true, 0644, []byte("# Managed by nwall\n[Socket]\nListenStream=\nListenStream=" +
		strings.Join(bindings, "\nListenStream=") + "\n")}
}

func replaceSocketPorts(bindings []string, number uint16) []string {
	next := make([]string, 0, len(bindings))
	for _, address := range bindings {
		host, _, _ := net.SplitHostPort(address)
		next = append(next, net.JoinHostPort(host, strconv.Itoa(int(number))))
	}
	slices.Sort(next)
	return slices.Compact(next)
}

func sshdEffective(path, account string) (map[string][]string, error) {
	if err := ensureSSHRuntimeDir(); err != nil {
		return nil, err
	}
	args := []string{"-T", "-f", path}
	if account != "" {
		args = append(args, "-C", "user="+account+",host=localhost,addr=127.0.0.1")
	}
	out, err := run(nil, sshdPath, args...)
	if err != nil {
		return nil, err
	}
	values := map[string][]string{}
	for _, line := range strings.Split(string(out), "\n") {
		if k, v, ok := strings.Cut(line, " "); ok {
			values[k] = append(values[k], v)
		}
	}
	return values, nil
}

func sshdPorts(values map[string][]string) []uint16 {
	ports := make([]uint16, 0, len(values["port"]))
	for _, value := range values["port"] {
		if p, err := parsePort(value); err == nil {
			ports = append(ports, p.Number)
		}
	}
	slices.Sort(ports)
	return slices.Compact(ports)
}

func firstSSHValue(values map[string][]string, key string) string {
	for _, v := range values[key] {
		return v
	}
	return ""
}

func sshKeysOnly(values map[string][]string) bool {
	if methods := firstSSHValue(values, "authenticationmethods"); methods != "" && methods != "any" {
		for _, method := range strings.FieldsFunc(methods, func(r rune) bool { return r == ' ' || r == ',' }) {
			if method != "publickey" {
				return false
			}
		}
		return true
	}
	return firstSSHValue(values, "pubkeyauthentication") == "yes" &&
		firstSSHValue(values, "passwordauthentication") == "no" &&
		firstSSHValue(values, "kbdinteractiveauthentication") == "no"
}

func requireAuthorizedKey(account string) error {
	u, err := user.Lookup(account)
	if err != nil {
		return err
	}
	effective, err := sshdEffective(sshdConfigPath, account)
	if err != nil {
		return err
	}
	for _, name := range strings.Fields(firstSSHValue(effective, "authorizedkeysfile")) {
		if name == "none" {
			continue
		}
		name = strings.NewReplacer("%h", u.HomeDir, "%u", u.Username, "%U", u.Uid, "%%", "%").Replace(name)
		if !filepath.IsAbs(name) {
			name = filepath.Join(u.HomeDir, name)
		}
		if _, err := os.Stat(name); err == nil {
			if _, err := run(nil, "ssh-keygen", "-l", "-f", name); err == nil {
				return nil
			}
		}
	}
	return fmt.Errorf("%s has no key in authorized_keys", account)
}

func rootKeyOrSudo() (bool, error) {
	if requireAuthorizedKey("root") == nil {
		return true, nil
	}
	if sudoUser() != "" {
		return false, nil
	}
	return false, errors.New("root needs a key in authorized_keys or a non-root admin running nwall via sudo")
}
