package main

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"

	tea "charm.land/bubbletea/v2"
	"github.com/aymanbagabas/go-udiff"
)

func sshPortsText(ports []uint16) string {
	text := make([]string, 0, len(ports))
	for _, number := range ports {
		text = append(text, fmt.Sprintf("%d/tcp", number))
	}
	return strings.Join(text, ", ")
}

func (u *ui) clearDuoInput() {
	if strings.HasPrefix(u.field.ID, "duo-") {
		clear(u.buffer)
		u.buffer, u.cursor = nil, 0
	}
	u.duoInput = duoCredentials{}
}

func (u *ui) finishSSHEdit() tea.Cmd {
	value := strings.TrimSpace(string(u.buffer))
	switch u.field.ID {
	case "sshd-port":
		p, err := parsePort(value)
		if err != nil || p.Protocol != "tcp" {
			u.err = "Enter a TCP port from 1 to 65535."
			return nil
		}
		return u.prepareSSH(sshRequest{Port: p.Number})
	case "duo-integration":
		if !duoIntegration.MatchString(value) {
			u.err = "Enter the 20-character Duo integration key."
			return nil
		}
		u.duoInput.Integration = value
		clear(u.buffer)
		u.edit(row{ID: "duo-secret"}, "")
	case "duo-secret":
		if !duoSecret.MatchString(value) {
			u.err = "Enter the 40-character Duo secret key."
			return nil
		}
		u.duoInput.Secret = value
		clear(u.buffer)
		u.edit(row{ID: "duo-host"}, "")
	case "duo-host":
		if !duoHost.MatchString(value) {
			u.err = "Enter the Duo API hostname, such as api-12345678.duosecurity.com."
			return nil
		}
		u.duoInput.Host = value
		creds := u.duoInput
		u.clearDuoInput()
		return u.prepareSSH(sshRequest{Duo: &creds})
	}
	return nil
}

func (u *ui) prepareSSH(request sshRequest) tea.Cmd {
	for u.kind() == "edit" {
		u.pop()
	}
	if u.sshErr != nil {
		u.err = displayError(u.sshErr)
		return nil
	}
	if u.view.Pending != nil {
		u.push(level{kind: "confirm", sel: -1})
		return nil
	}
	u.busy = true
	request.Fail2ban = u.fail2ban
	return func() tea.Msg {
		p, err := newSSHPlanForHost(request, u.login, u.platform.PVEVersion != "")
		if request.Duo != nil {
			*request.Duo = duoCredentials{}
		}
		return planMsg{p, err}
	}
}

func (p plan) diff() string {
	if p.PVE == nil && p.SSH == nil && p.Fail2ban == nil {
		return configDiff(p.Before[configPath].Data, p.After[configPath].Data)
	}
	var b strings.Builder
	if p.PVE != nil {
		b.WriteString(pvePreview(p.PVE))
	}
	b.WriteString(udiff.Unified("current "+configPath, "proposed "+configPath,
		string(p.Before[configPath].Data), string(p.After[configPath].Data)))
	if p.SSH != nil {
		for _, path := range []string{sshdDropinPath, sshSocketPath, sshdPAMPath, sshdRootPAMPath} {
			b.WriteString(udiff.Unified("current "+path, "proposed "+path,
				string(p.SSH.Before.Files[path].Data), string(p.SSH.After.Files[path].Data)))
		}
	}
	b.WriteString(fail2banDiff(p.Before, p.After))
	if b.Len() == 0 {
		return "Configuration is unchanged.\n"
	}
	return b.String()
}

var sshSettingNames = map[string]string{
	"port": "SSH ports", "root": "Root login", "users": "All users", "duo": "Duo", "login": "Login",
}

// The sshd options that make up each row of the SSH tab.
var sshSettingOptions = map[string][]string{
	"port":  {"port"},
	"root":  {"permitrootlogin", "authenticationmethods", "pubkeyauthentication"},
	"users": {"passwordauthentication", "kbdinteractiveauthentication", "pubkeyauthentication", "authenticationmethods"},
	"duo":   {"usepam", "kbdinteractiveauthentication", "authenticationmethods"},
	"login": {"authenticationmethods"},
}

var sshOptionNames = map[string]string{
	"port": "Port", "permitrootlogin": "PermitRootLogin", "authenticationmethods": "AuthenticationMethods",
	"pubkeyauthentication": "PubkeyAuthentication", "passwordauthentication": "PasswordAuthentication",
	"kbdinteractiveauthentication": "KbdInteractiveAuthentication", "usepam": "UsePAM",
	"usedns": "UseDNS", "pamservicename": "PAMServiceName",
}

func sshSettingOf(option string) string {
	switch option {
	case "port":
		return "port"
	case "permitrootlogin":
		return "root"
	case "usepam", "usedns", "pamservicename":
		return "duo"
	}
	return "users"
}

func (u *ui) sshRows() []row {
	s := u.view.SSH
	if s.Error != "" {
		return []row{{Text: s.Error, Palette: "warn", Info: true}}
	}
	activation := "ssh.service"
	if s.Socket {
		activation = "ssh.socket"
	}
	duo := onOff(s.Duo)
	if s.Duo && !s.ManagedDuo {
		duo += " · outside nwall"
	}
	conflicts := map[string][]string{}
	for _, conflict := range s.Conflicts {
		file, directive, _ := strings.Cut(conflict, " · ")
		option, _, _ := strings.Cut(directive, " ")
		if option == "challengeresponseauthentication" {
			option = "kbdinteractiveauthentication"
		}
		key := sshSettingOf(option)
		conflicts[key] = append(conflicts[key], filepath.Base(file))
	}
	setting := func(key, value, note string) row {
		palette := ""
		if files := unique(conflicts[key]); len(files) > 0 {
			conflict := "⚠ conflict · " + strings.Join(files, ", ")
			if key == "root" && note != "" {
				note += " · " + conflict
			} else {
				note = conflict
			}
			palette = "warn"
		}
		return row{ID: "ssh-setting", Key: key, Cells: []cell{{text: sshSettingNames[key], width: 13},
			{text: value, width: 26}, {text: note, palette: palette}}}
	}
	rootNote := ""
	if s.RootAdmin != "" {
		rootNote = "admin via sudo from " + terminalText(s.RootAdmin)
	}
	return []row{
		setting("port", sshPortsText(s.Ports), activation),
		setting("root", s.Root, rootNote),
		setting("users", s.Users, ""),
		setting("duo", duo, ""),
		setting("login", s.Login, ""),
	}
}

func (u *ui) sshActions(key string) []row {
	s := u.view.SSH
	if s.Error != "" {
		return nil
	}
	action := func(id, text string) []row { return []row{{Info: true}, {ID: id, Text: text}} }
	if pve := u.view.Proxmox; pve != nil {
		if pve.ReadOnly != "" {
			return []row{{Text: pve.modeLine(), Info: true}}
		}
		if pve.Membership.Cluster != nil && pve.Membership.Cluster.Nodes > 1 {
			blocked := func(reason string) row { return row{Text: reason, Info: true} }
			switch key {
			case "port":
				return []row{blocked(pveSSHPortReason)}
			case "root":
				label := "Require a key for root"
				if s.RootKeys {
					label = "Allow root passwords"
				}
				return append([]row{blocked(pveSSHRootReason)}, action("sshd-root", label)...)
			case "duo":
				rows := []row{blocked(pveSSHDuoReason)}
				if s.ManagedDuo {
					rows = append(rows, action("sshd-duo", "Turn Duo off")...)
				}
				return rows
			}
		}
	}
	switch key {
	case "port":
		return action("sshd-port", "Move SSH to another port…")
	case "root":
		if s.RootKeys {
			return action("sshd-root", "Allow root passwords")
		}
		return action("sshd-root", "Require a key for root")
	case "users":
		if s.AllKeys {
			return action("sshd-users", "Allow passwords for users")
		}
		return action("sshd-users", "Require keys for all users")
	case "duo":
		if s.Duo {
			return action("sshd-duo", "Turn Duo off")
		}
		return action("sshd-duo", "Turn Duo on…")
	}
	return nil
}

type sshDetailMsg struct {
	key  string
	rows []row
}

func loadSSHDetail(key string, socket bool) tea.Cmd {
	return func() tea.Msg { return sshDetailMsg{key, sshDetailRows(key, socket)} }
}

// sshDetailRows shows, for each option behind a setting, the value sshd
// uses and the file it comes from. sshd keeps the first value it reads, so
// a different value in a later file is ignored.
func sshDetailRows(key string, socket bool) []row {
	failed := func(err error) []row { return []row{{Text: displayError(err), Palette: "warn", Info: true}} }
	dropin, err := readFile(sshdDropinPath)
	if err != nil {
		return failed(err)
	}
	directives := dropinDirectives(dropin)
	foreign, err := foreignSSHDirectives()
	if err != nil {
		return failed(err)
	}
	directives = append(directives, foreign...)
	var rows []row
	if key == "port" && socket {
		bindings, err := sshSocketBindings()
		if err != nil {
			return failed(err)
		}
		override, err := readFile(sshSocketPath)
		if err != nil {
			return failed(err)
		}
		source := "ssh.socket unit"
		if override.Present {
			source = sshSocketPath
		}
		rows = append(sshOptionRow("ListenStream", strings.Join(bindings, ", "), source, ""),
			row{Info: true}, row{Info: true, Palette: "dim", Text: "With socket activation, systemd listens; sshd's Port setting is not used."})
		return rows
	}
	account := ""
	if key == "root" {
		account = "root"
	}
	effective, err := sshdEffective(sshdConfigPath, account)
	if err != nil {
		return failed(err)
	}
	for _, option := range sshSettingOptions[key] {
		rows = append(rows, sshOptionRows(option, effective[option], directives, account != "")...)
	}
	if key == "root" {
		rows = append(rows, row{Info: true, Palette: "dim", Text: "Values for root include Match blocks that apply to root."})
	}
	if key == "duo" {
		rows = append(rows, duoDetailRows(dropin)...)
	}
	return rows
}

func dropinDirectives(file savedFile) []sshDirective {
	if !file.Present {
		return nil
	}
	_, body, _ := strings.Cut(string(file.Data), "\n")
	var directives []sshDirective
	conditional := false
	for _, line := range strings.Split(body, "\n") {
		option, value := sshOption(line)
		switch option {
		case "":
		case "match":
			conditional = true
		default:
			directives = append(directives, sshDirective{sshdDropinPath, option, value, conditional})
		}
	}
	return directives
}

func sshNormal(value string) string {
	value = strings.ToLower(strings.Join(strings.Fields(strings.Trim(value, "\"")), " "))
	if value == "without-password" {
		return "prohibit-password"
	}
	return value
}

// sshOptionRow shows a value and, on the next line, where it comes from, so
// a long file name fits an 80-column terminal.
func sshOptionRow(name, value, source, palette string) []row {
	return []row{
		{Info: true, Cells: []cell{{text: name, width: 30}, {text: value, palette: palette}}},
		{Info: true, Cells: []cell{{text: "", width: 30}, {text: source, palette: "dim"}}},
	}
}

func sshOptionRows(option string, values []string, directives []sshDirective, matches bool) []row {
	name := sshOptionNames[option]
	var same []sshDirective
	for _, d := range directives {
		k := d.key
		if k == "challengeresponseauthentication" {
			k = "kbdinteractiveauthentication"
		}
		if k == option && (matches || !d.conditional) {
			same = append(same, d)
		}
	}
	if option == "port" {
		var files []string
		for _, d := range same {
			files = append(files, d.file)
		}
		source := strings.Join(unique(files), ", ")
		if source == "" {
			source = "OpenSSH default"
		}
		return sshOptionRow(name, strings.Join(values, ", "), source, "")
	}
	value := firstSSHValue(map[string][]string{option: values}, option)
	source, decided := "OpenSSH default", -1
	// A Match block that applies overrides the global value, so look there first.
	for _, conditional := range []bool{true, false} {
		for i, d := range same {
			if decided < 0 && d.conditional == conditional && sshNormal(d.value) == sshNormal(value) {
				source, decided = d.file, i
				if conditional {
					source += " · Match block"
				}
			}
		}
	}
	if decided < 0 && slices.ContainsFunc(same, func(d sshDirective) bool { return !d.conditional }) {
		source = "not found in the files nwall reads"
	}
	rows := sshOptionRow(name, value, source, "")
	for i, d := range same {
		if i == decided || sshNormal(d.value) == sshNormal(value) {
			continue
		}
		note := " · ignored, the first value wins"
		if d.conditional {
			note = " · in a Match block"
		}
		rows = append(rows, sshOptionRow("", terminalText(d.value)+note, d.file, "warn")...)
	}
	return rows
}

func duoDetailRows(dropin savedFile) []row {
	settings, err := parseSSHSettings(dropin)
	if err != nil {
		return []row{{Text: displayError(err), Palette: "warn", Info: true}}
	}
	pam, err := readFile(sshdPAMPath)
	if err != nil {
		return []row{{Text: displayError(err), Palette: "warn", Info: true}}
	}
	module := "no pam_duo.so"
	if pamHasDuo(pam) {
		module = "pam_duo.so"
	}
	rows := append([]row{{Info: true}}, sshOptionRow("PAM stack", module, sshdPAMPath, "")...)
	switch {
	case settings.Duo != "":
		rows = append(rows, sshOptionRow("Duo configuration", "managed by nwall", duoConfigPath(settings.Duo), "")...)
		if settings.DuoRoot && !yes(settings.AllKeys) {
			rows = append(rows, sshOptionRow("PAM stack for root", sshdRootPAM, sshdRootPAMPath, "")...)
		}
	case pamHasDuo(pam):
		rows = append(rows, sshOptionRow("Duo configuration", "outside nwall", sshdPAMPath, "warn")...)
	}
	return rows
}

// History detail

func loadHistoryDetail(id string, entries []historyEntry) tea.Cmd {
	base, found := "", false
	for _, e := range entries {
		if found && (e.Status == "confirmed" || e.Status == "original") {
			base = e.ID
			break
		}
		found = found || e.ID == id
	}
	return func() tea.Msg {
		var d historyDetail
		next, err := readHistory(id)
		if err == nil && next.PVE {
			d.changes = slices.Clone(next.Changes)
			d.diff, err = pveHistoryDiff(next)
			if err != nil {
				d.err = displayError(err)
			}
			return historyDetailMsg{id, d}
		}
		if err == nil && base == "" {
			d.changes = []string{"The configuration before nwall's first apply"}
			return historyDetailMsg{id, d}
		}
		var prev historyEntry
		if err == nil {
			prev, err = readHistory(base)
		}
		// A version saved before nwall's first SSH change stores no SSH files;
		// SSH was then still in its original state.
		var original *sshSnapshot
		if err == nil && (prev.SSH == nil || next.SSH == nil) {
			original, err = originalSSH()
		}
		if prev.SSH == nil {
			prev.SSH = original
		}
		if next.SSH == nil {
			next.SSH = original
		}
		if err == nil && (prev.Fail2ban == nil || next.Fail2ban == nil) {
			var original *fail2banOriginal
			original, err = originalFail2ban()
			if original != nil {
				for _, entry := range []*historyEntry{&prev, &next} {
					if entry.Fail2ban == nil && !entry.Files[fail2banPath].Present {
						entry.Fail2ban = &original.Service
						entry.Files[fail2banPath] = original.File
					}
				}
			}
		}
		if err != nil {
			d.err = displayError(err)
			return historyDetailMsg{id, d}
		}
		d.changes, d.diff = historyChanges(prev, next), historyDiff(prev, next)
		return historyDetailMsg{id, d}
	}
}

func pveHistoryDiff(entry historyEntry) (string, error) {
	left, right := "before", "after"
	if entry.Status == "rollback stopped" {
		left, right = "expected", "observed"
	}
	dir := filepath.Join(historyPath, entry.ID)
	if _, err := os.Stat(filepath.Join(dir, right)); err != nil {
		if os.IsNotExist(err) {
			return "", nil
		}
		return "", err
	}
	var diff strings.Builder
	for _, file := range []string{"cluster.fw", "host.fw"} {
		x, err := readFile(filepath.Join(dir, left, file))
		if err != nil {
			return "", err
		}
		y, err := readFile(filepath.Join(dir, right, file))
		if err != nil {
			return "", err
		}
		diff.WriteString(udiff.Unified(left+"/"+file, right+"/"+file, string(x.Data), string(y.Data)))
	}
	return diff.String(), nil
}

// historyChanges compares a version with the confirmed version before it.
func historyChanges(prev, next historyEntry) []string {
	var lines []string
	before, after := prev.Files[configPath].Data, next.Files[configPath].Data
	_, old, _, oldErr := splitConfig(before)
	_, now, _, nowErr := splitConfig(after)
	switch {
	case oldErr != nil || nowErr != nil:
		if string(before) != string(after) {
			lines = append(lines, "nftables.conf changed")
		}
	case old != nil || now != nil:
		lines = append(lines, firewallChanges(old, now)...)
	}
	if prev.BootEnabled != nil && next.BootEnabled != nil && *prev.BootEnabled != *next.BootEnabled {
		lines = append(lines, "Debian's nftables.service at boot: "+onOff(*next.BootEnabled))
	}
	ipv6 := ipv6Conf + "default" + ipv6Disable
	if a, b := prev.Tuning[ipv6], next.Tuning[ipv6]; b != "" && a != b {
		lines = append(lines, "IPv6 in the kernel: "+onOff(b != "1"))
	}
	if a, b := prev.Tuning[ipForward], next.Tuning[ipForward]; b != "" && a != b {
		lines = append(lines, "IPv4 forwarding in the kernel: "+onOff(b == "1"))
	}
	lines = append(lines, sshHistoryChanges(prev.SSH, next.SSH)...)
	if fail2banDiff(prev.Files, next.Files) != "" {
		lines = append(lines, "Fail2ban jail configuration changed")
	}
	if prev.Fail2ban != nil && next.Fail2ban != nil && *prev.Fail2ban != *next.Fail2ban {
		line := "Fail2ban at boot: " + next.Fail2ban.Enablement + " · running " + onOff(next.Fail2ban.Running)
		switch {
		case !next.Fail2ban.Installed:
			line = fail2banPreinstallNote
		case !prev.Fail2ban.Installed:
			line = "Installed fail2ban · " + line
		}
		lines = append(lines, line)
	}
	if len(lines) == 0 {
		lines = append(lines, "No configuration change")
	}
	return lines
}

func sshHistoryChanges(prev, next *sshSnapshot) []string {
	if prev == nil || next == nil {
		return nil
	}
	var lines []string
	if !slices.Equal(prev.Ports, next.Ports) {
		lines = append(lines, "SSH ports: "+sshPortsText(prev.Ports)+" → "+sshPortsText(next.Ports))
	}
	a, errA := parseSSHSettings(prev.Files[sshdDropinPath])
	b, errB := parseSSHSettings(next.Files[sshdDropinPath])
	if errA == nil && errB == nil {
		keys := func(on bool) string {
			if on {
				return "keys only"
			}
			return "password allowed"
		}
		if yes(a.RootKeys) != yes(b.RootKeys) {
			lines = append(lines, "Root login: "+keys(yes(b.RootKeys)))
		}
		if yes(a.AllKeys) != yes(b.AllKeys) {
			lines = append(lines, "All users: "+keys(yes(b.AllKeys)))
		}
		switch {
		case (a.Duo != "") != (b.Duo != ""):
			lines = append(lines, "Duo: "+onOff(b.Duo != ""))
		case a.Duo != b.Duo:
			lines = append(lines, "Duo: new integration")
		}
	}
	if len(lines) == 0 && !reflect.DeepEqual(prev.Files, next.Files) {
		lines = append(lines, "SSH configuration files changed")
	}
	return lines
}

func historyDiff(prev, next historyEntry) string {
	var b strings.Builder
	nft := udiff.Unified("before "+configPath, "after "+configPath,
		string(prev.Files[configPath].Data), string(next.Files[configPath].Data))
	if nft == "" {
		nft = "The nftables file is unchanged.\n"
	}
	b.WriteString(nft)
	if prev.SSH != nil && next.SSH != nil {
		for _, path := range []string{sshdDropinPath, sshSocketPath, sshdPAMPath, sshdRootPAMPath} {
			b.WriteString(udiff.Unified("before "+path, "after "+path,
				string(prev.SSH.Files[path].Data), string(next.SSH.Files[path].Data)))
		}
	}
	b.WriteString(fail2banDiff(prev.Files, next.Files))
	return b.String()
}

func fail2banDiff(before, after files) string {
	var diff strings.Builder
	for _, path := range []string{fail2banPath, pveFilter, pbsFilter} {
		diff.WriteString(udiff.Unified("before "+path, "after "+path, string(before[path].Data), string(after[path].Data)))
	}
	return diff.String()
}
