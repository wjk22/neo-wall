package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"time"
)

const debianSSHIncludes = "/etc/ssh/sshd_config.d/*.conf"

type sshDirective struct {
	file, key, value string
	conditional      bool
}

func foreignSSHDirectives() ([]sshDirective, error) {
	var directives []sshDirective
	stack := map[string]bool{}
	var scan func(string, bool) error
	scan = func(path string, conditional bool) error {
		if path == sshdDropinPath {
			return nil
		}
		if stack[path] || len(stack) >= 16 {
			return errors.New("recursive sshd Include")
		}
		stack[path] = true
		defer delete(stack, path)
		body, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, line := range strings.Split(string(body), "\n") {
			key, value := sshOption(line)
			switch key {
			case "":
			case "match":
				conditional = true
			case "include":
				for _, pattern := range strings.Fields(value) {
					if strings.Count(pattern, "\"")%2 != 0 || strings.ContainsRune(pattern, '\\') {
						return fmt.Errorf("cannot verify sshd Include syntax in %s", path)
					}
					pattern = strings.Trim(pattern, "\"")
					if !filepath.IsAbs(pattern) {
						pattern = filepath.Join("/etc/ssh", pattern)
					}
					files, err := filepath.Glob(pattern)
					if err != nil {
						return err
					}
					for _, file := range files {
						if err := scan(file, conditional); err != nil {
							return err
						}
					}
				}
			default:
				directives = append(directives, sshDirective{path, key, value, conditional})
			}
		}
		return nil
	}
	err := scan(sshdConfigPath, false)
	return directives, err
}

func sshOption(line string) (string, string) {
	line, _, _ = strings.Cut(line, "#")
	line = strings.TrimSpace(line)
	if i := strings.IndexAny(line, " \t="); i >= 0 {
		return strings.ToLower(line[:i]), strings.TrimLeft(line[i:], " \t=")
	}
	return strings.ToLower(line), ""
}

func sshConflicts(settings sshSettings, socket bool, foreign []sshDirective) []string {
	_, body, _ := bytes.Cut(renderSSHDropin(settings, socket).Data, []byte("\n"))
	expected := map[string][]string{}
	for _, line := range strings.Split(string(body), "\n") {
		key, value := sshOption(line)
		if key != "" {
			expected[key] = append(expected[key], value)
		}
	}
	var conflicts []string
	for _, d := range foreign {
		key := d.key
		if key == "challengeresponseauthentication" {
			key = "kbdinteractiveauthentication"
		}
		if values := expected[key]; len(values) > 0 && !slices.Contains(values, d.value) {
			conflicts = append(conflicts, fmt.Sprintf("%s · %s %s", d.file, d.key, d.value))
		}
	}
	slices.Sort(conflicts)
	return slices.Compact(conflicts)
}

// Test the candidate with the same Debian Include order while leaving the real
// configuration in place. Other Include files still resolve under /etc/ssh.
func withSSHTestConfig(dropin savedFile, verify func(string) error) error {
	if err := ensureSSHRuntimeDir(); err != nil {
		return err
	}
	dir, err := os.MkdirTemp("", "nwall-sshd-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	source, err := os.ReadFile(sshdConfigPath)
	if err != nil {
		return err
	}
	names, err := filepath.Glob(debianSSHIncludes)
	if err != nil {
		return err
	}
	if dropin.Present {
		names = append(names, sshdDropinPath)
		slices.Sort(names)
		names = slices.Compact(names)
		if err := os.WriteFile(filepath.Join(dir, filepath.Base(sshdDropinPath)), dropin.Data, 0600); err != nil {
			return err
		}
	}
	var includes []string
	for _, name := range names {
		if name == sshdDropinPath {
			if dropin.Present {
				includes = append(includes, filepath.Join(dir, filepath.Base(name)))
			}
		} else {
			includes = append(includes, name)
		}
	}
	lines := strings.Split(string(source), "\n")
	found, conditional := false, false
	for i, line := range lines {
		key, value := sshOption(line)
		if key == "match" {
			conditional = true
		}
		if key != "include" {
			continue
		}
		var rewritten []string
		for _, pattern := range strings.Fields(value) {
			if slices.Contains([]string{debianSSHIncludes, "sshd_config.d/*.conf"}, strings.Trim(pattern, "\"")) {
				if conditional || found {
					return errors.New("sshd_config needs one global Include for Debian's sshd_config.d")
				}
				found = true
				for _, name := range includes {
					rewritten = append(rewritten, fmt.Sprintf("%q", name))
				}
			} else {
				rewritten = append(rewritten, pattern)
			}
		}
		if len(rewritten) == 0 {
			lines[i] = ""
		} else {
			lines[i] = "Include " + strings.Join(rewritten, " ")
		}
	}
	if !found && dropin.Present {
		return errors.New("sshd_config needs a global Include for Debian's sshd_config.d")
	}
	candidate := filepath.Join(dir, "sshd_config")
	if err := os.WriteFile(candidate, []byte(strings.Join(lines, "\n")), 0600); err != nil {
		return err
	}
	if _, err := run(nil, sshdPath, "-t", "-f", candidate); err != nil {
		return err
	}
	return verify(candidate)
}

func verifySSHOptions(path string, snapshot sshSnapshot, checkPort bool) error {
	settings, err := parseSSHSettings(snapshot.Files[sshdDropinPath])
	if err != nil {
		return err
	}
	if settings.RootKeys != nil || settings.AllKeys != nil || settings.Duo != "" {
		directives, err := foreignSSHDirectives()
		if err != nil {
			return err
		}
		for _, d := range directives {
			if d.conditional && slices.Contains([]string{"permitrootlogin", "passwordauthentication",
				"kbdinteractiveauthentication", "challengeresponseauthentication", "authenticationmethods",
				"pubkeyauthentication", "usepam", "pamservicename"}, d.key) {
				return fmt.Errorf("SSH authentication is also set in a Match block in %s", d.file)
			}
		}
	}
	global, err := sshdEffective(path, "")
	if err != nil {
		return err
	}
	if checkPort && !snapshot.Socket && !slices.Equal(sshdPorts(global), snapshot.Ports) {
		return errors.New("another sshd Port setting conflicts with the port move")
	}
	if checkPort && !snapshot.Socket {
		for _, address := range global["listenaddress"] {
			if !slices.Contains(snapshot.Ports, socketPorts([]string{address})[0]) {
				return errors.New("another sshd ListenAddress binds a port outside the port move")
			}
		}
	}
	wants := map[string]string{}
	if settings.Duo != "" {
		method := "keyboard-interactive:pam"
		if yes(settings.AllKeys) {
			method = "publickey,keyboard-interactive:pam"
		} else if err := checkDuoPasswordPAM(); err != nil {
			return err
		}
		if service := firstSSHValue(global, "pamservicename"); service != "" && service != "sshd" {
			return errors.New("another sshd PAMServiceName setting wins")
		}
		wants = map[string]string{"authenticationmethods": method, "usepam": "yes", "usedns": "no",
			"passwordauthentication": "no", "kbdinteractiveauthentication": "yes"}
	} else if settings.AllKeys != nil {
		password, method := "yes", "any"
		if yes(settings.AllKeys) {
			password, method = "no", "publickey"
		}
		wants = map[string]string{"passwordauthentication": password, "kbdinteractiveauthentication": "no",
			"authenticationmethods": method}
	}
	if settings.RootKeys != nil || settings.Duo != "" {
		root, err := sshdEffective(path, "root")
		if err != nil {
			return err
		}
		switch {
		case settings.Duo != "" && settings.DuoRoot:
			if firstSSHValue(root, "permitrootlogin") != "yes" ||
				firstSSHValue(root, "authenticationmethods") != "publickey,keyboard-interactive:pam" ||
				firstSSHValue(root, "pubkeyauthentication") != "yes" {
				return errors.New("sshd would not require a key and Duo for root")
			}
			if !yes(settings.AllKeys) && firstSSHValue(root, "pamservicename") != sshdRootPAM {
				return errors.New("sshd would use the password PAM stack for root")
			}
		case settings.Duo != "":
			if firstSSHValue(root, "permitrootlogin") != "no" {
				return errors.New("sshd would enable root login while applying Duo")
			}
		default:
			want := "yes"
			if yes(settings.RootKeys) {
				want = "prohibit-password"
			}
			got := firstSSHValue(root, "permitrootlogin")
			if got != want && !(want == "prohibit-password" && got == "without-password") {
				return errors.New("another sshd PermitRootLogin setting wins")
			}
			methods := firstSSHValue(root, "authenticationmethods")
			if yes(settings.RootKeys) && (firstSSHValue(root, "pubkeyauthentication") != "yes" ||
				methods != "any" && !slices.Contains(strings.Fields(methods), "publickey")) {
				return errors.New("another sshd setting prevents a root key login")
			}
		}
	}
	if yes(settings.AllKeys) && firstSSHValue(global, "pubkeyauthentication") != "yes" {
		return errors.New("another sshd PubkeyAuthentication setting wins")
	}
	for key, value := range wants {
		if firstSSHValue(global, key) != value {
			return fmt.Errorf("another sshd %s setting wins", key)
		}
	}
	return nil
}

// Debian's pam_unix entry skips pam_deny only on success. A sufficient
// module or a jump out of common-auth could bypass the Duo rule.
func checkDuoPasswordPAM() error {
	body, err := os.ReadFile("/etc/pam.d/common-auth")
	if err != nil {
		return err
	}
	var stack [][]string
	for _, line := range strings.Split(string(body), "\n") {
		if fields := sshFields(line); len(fields) != 0 {
			stack = append(stack, fields)
		}
	}
	primary := []string{"auth", "[success=1", "default=ignore]", "pam_unix.so"}
	if len(stack) >= 2 && len(stack[0]) >= len(primary) && slices.Equal(stack[0][:len(primary)], primary) &&
		slices.Equal(stack[1], []string{"auth", "requisite", "pam_deny.so"}) {
		for _, fields := range stack[2:] {
			if len(fields) < 3 || fields[0] != "auth" || !slices.Contains([]string{"required", "requisite", "optional"}, fields[1]) {
				return errors.New("Duo with passwords requires Debian's common-auth password stack")
			}
		}
		return nil
	}
	return errors.New("Duo with passwords requires Debian's common-auth password stack")
}

func validateSSH(snapshot sshSnapshot, portChange bool) error {
	return withSSHTestConfig(snapshot.Files[sshdDropinPath], func(path string) error {
		return verifySSHOptions(path, snapshot, portChange)
	})
}

func readSSHSnapshot() (sshSnapshot, error) {
	var s sshSnapshot
	var err error
	s.Files, err = readSSHFiles()
	if err != nil {
		return s, err
	}
	s.Socket, err = activeSSHMode()
	if err != nil {
		return s, err
	}
	if s.Socket {
		s.Bindings, err = sshSocketBindings()
		s.Ports = socketPorts(s.Bindings)
	} else {
		s.Ports, err = sshPortsFromProc(false)
	}
	if err == nil && len(s.Ports) == 0 {
		err = errors.New("the SSH listener port could not be determined")
	}
	return s, err
}

func inspectSSH() sshView {
	s, err := readSSHSnapshot()
	if err != nil {
		return sshView{Error: displayError(err)}
	}
	v := sshView{Ports: s.Ports, Socket: s.Socket}
	settings, err := parseSSHSettings(s.Files[sshdDropinPath])
	if err != nil {
		v.Error = displayError(err)
	}
	root, rootErr := sshdEffective(sshdConfigPath, "root")
	users, usersErr := sshdEffective(sshdConfigPath, "")
	if rootErr != nil || usersErr != nil {
		v.Error = displayError(errors.Join(rootErr, usersErr))
		return v
	}
	v.ManagedDuo = settings.Duo != ""
	v.Duo = pamHasDuo(s.Files[sshdPAMPath])
	rootPolicy := firstSSHValue(root, "permitrootlogin")
	rootMethods := firstSSHValue(root, "authenticationmethods")
	v.RootKeys = rootPolicy == "prohibit-password" || rootPolicy == "without-password" || settings.DuoRoot
	v.AllKeys = sshKeysOnly(users)
	if v.ManagedDuo {
		v.AllKeys = yes(settings.AllKeys)
	}
	v.Root = "password allowed"
	rootNeedsKey := false
	switch {
	case rootPolicy == "no":
		v.Root = "disabled"
		rootNeedsKey = v.ManagedDuo && yes(settings.RootKeys)
	case rootPolicy == "forced-commands-only":
		v.Root = "forced commands only"
	case v.Duo && v.RootKeys:
		v.Root, rootNeedsKey = "key + Duo push", true
	case v.RootKeys || strings.HasPrefix(rootMethods, "publickey"):
		v.Root, rootNeedsKey = "keys only", true
	}
	if rootNeedsKey && requireAuthorizedKey("root") != nil {
		v.Root = "no SSH login (no key)"
		v.RootAdmin = sudoUser()
	}
	v.Users, v.Login = "password allowed", "key or password"
	if v.AllKeys {
		v.Users, v.Login = "keys only", "key"
	}
	if v.Duo {
		v.Login = "password + Duo push"
		if v.AllKeys {
			v.Login = "key + Duo push"
		}
	}
	if directives, err := foreignSSHDirectives(); err == nil {
		v.Conflicts = sshConflicts(settings, v.Socket, directives)
	}
	return v
}

func reloadSSH(next sshSnapshot, socketChanged, portChanged bool) error {
	if err := ensureSSHRuntimeDir(); err != nil {
		return err
	}
	if _, err := run(nil, sshdPath, "-t"); err != nil {
		return err
	}
	if err := verifySSHOptions(sshdConfigPath, next, portChanged); err != nil {
		return err
	}
	if next.Socket {
		if err := validateSocketRestart(); err != nil {
			return err
		}
		if socketChanged {
			for _, args := range [][]string{{"daemon-reload"}, {"stop", "ssh.socket", "ssh.service"}, {"start", "ssh.socket"}} {
				if _, err := run(nil, "systemctl", args...); err != nil {
					return err
				}
			}
		} else if _, err := run(nil, "systemctl", "stop", "ssh.service"); err != nil {
			// A SIGHUP would make sshd try to bind the systemd-owned socket.
			return err
		}
	} else {
		if _, err := run(nil, "systemctl", "is-active", "--quiet", "ssh.service"); err == nil {
			if _, err := run(nil, "systemctl", "reload", "ssh.service"); err != nil {
				return err
			}
		} else if !next.Socket {
			if _, err := run(nil, "systemctl", "start", "ssh.service"); err != nil {
				return err
			}
		}
	}
	if portChanged {
		deadline := time.Now().Add(4 * time.Second)
		for {
			ports, err := sshPortsFromProc(false)
			if err == nil && slices.Equal(ports, next.Ports) {
				break
			}
			if time.Now().After(deadline) {
				return fmt.Errorf("sshd did not start listening on the expected ports %v", next.Ports)
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	return nil
}

func ensureSSHRuntimeDir() error {
	const dir = "/run/sshd"
	if err := os.Mkdir(dir, 0755); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !info.IsDir() || !ok || stat.Uid != 0 || info.Mode().Perm()&0022 != 0 {
		return errors.New("/run/sshd must be a root-owned directory")
	}
	return nil
}

func validateSocketRestart() error {
	out, err := run(nil, "systemctl", "show", "-p", "KillMode", "-p", "ExecStop", "-p", "ExecStopPost", "ssh.service")
	if err != nil {
		return err
	}
	values := map[string]string{}
	for _, line := range strings.Split(string(out), "\n") {
		key, value, _ := strings.Cut(line, "=")
		values[key] = value
	}
	if values["KillMode"] != "process" || values["ExecStop"] != "" || values["ExecStopPost"] != "" {
		return errors.New("changing ssh.socket requires Debian's process-only SSH service shutdown")
	}
	accept, err := run(nil, "systemctl", "show", "--property=Accept", "--value", "ssh.socket")
	if err != nil || strings.TrimSpace(string(accept)) != "no" {
		return errors.New("changing ssh.socket requires Debian's Accept=no socket")
	}
	return nil
}

func applySSHFiles(next sshSnapshot, portChanged bool) error {
	current, err := readSSHFiles()
	if err != nil {
		return err
	}
	if err := writeSSHFiles(next.Files, current); err != nil {
		return err
	}
	socketChanged := next.Socket && (!reflect.DeepEqual(next.Files[sshSocketPath], current[sshSocketPath]) || portChanged)
	return reloadSSH(next, socketChanged, portChanged)
}
