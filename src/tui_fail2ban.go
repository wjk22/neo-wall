package main

import (
	"fmt"
	"strings"

	tea "charm.land/bubbletea/v2"
)

func (u *ui) fail2banDetail() bool {
	return u.kind() == "fail2ban-jail" || u.kind() == "fail2ban-ban"
}

func (v fail2banView) status() (string, string) {
	switch {
	case v.Service == nil:
		return "unknown", "warn"
	case !v.Service.Installed:
		return "not installed", "dim"
	case !v.Service.Running:
		return "stopped · 0 jails running · 0 current bans", "warn"
	case !v.RuntimeRead:
		return "running · jail and ban counts unavailable", "warn"
	}
	jails, bans, known := v.counts()
	count := fmt.Sprint(bans)
	if !known {
		count = "?"
	}
	return fmt.Sprintf("running · jails on %d · bans now %s", jails, count), "allow"
}

func (u *ui) fail2banList() screen {
	v := u.view.Fail2ban
	s := screen{keys: "↑ ↓ Move · Enter Details · Space Toggle · " + keysBrowse}
	status, palette := v.status()
	if v.Service == nil {
		return screen{rows: append([]row{{Text: "Fail2ban status: " + status, Palette: palette, Info: true},
			{Text: terminalText(v.Error), Palette: "warn", Info: true}}, u.pendingRows()...), keys: keysBrowse}
	}
	line := "not installed"
	if v.Service.Installed {
		line = "installed · stopped"
		if v.Service.Running {
			line = "installed · running"
		}
		if v.Version != "" {
			line += " · " + terminalText(v.Version)
		}
		var actions []string
		for _, j := range v.Jails {
			if j.Active {
				actions = append(actions, j.Actions...)
			}
		}
		if len(actions) > 0 {
			line += " · actions: " + terminalText(strings.Join(unique(actions), ", "))
		} else if j := v.jail("sshd"); j != nil && j.Settings["banaction"].Value != "" {
			line += " · configured action: " + terminalText(j.Settings["banaction"].Value)
		}
	}
	s.rows = append(s.rows, row{Text: line, Info: true, Palette: palette})
	for _, err := range unique([]string{v.Error, v.RuntimeError}) {
		if err != "" {
			s.rows = append(s.rows, row{Text: terminalText(err), Info: true, Palette: "warn"})
		}
	}
	if !v.Service.Installed || !v.Service.Running {
		text := "Install fail2ban with the sshd jail"
		if v.Service.Installed {
			text = "Start and enable fail2ban"
		}
		palette := ""
		if u.fail2ban.Setup {
			text += " · queued"
			palette = "warn"
		}
		s.rows = append(s.rows, row{ID: "fail2ban-setup", Text: text, Palette: palette})
	}
	if len(v.Jails) > 0 {
		logWidth := min(38, max(21, u.width-61))
		columns := func(name, state, source, count, rule, stateColor, sourceColor string) []cell {
			return []cell{{text: name, width: 14}, {text: state, width: 5, palette: stateColor},
				{text: source, width: logWidth, palette: sourceColor}, {text: count, width: 6, right: true}, {text: rule}}
		}
		s.header = columns("JAIL", "STATE", "WATCHES", "BANNED", "RULE", "", "")
		for _, j := range v.Jails {
			state, color := u.fail2banJailState(j)
			source, sourceColor := j.source(), ""
			if len(j.Missing) > 0 {
				source = "⚠ missing " + j.Missing[0]
				sourceColor = "warn"
			}
			count := "0"
			if j.Count != nil {
				count = fmt.Sprint(*j.Count)
			} else if j.Active || v.Service.Running && !v.RuntimeRead {
				count = "?"
			}
			s.rows = append(s.rows, row{ID: "fail2ban-jail", Key: j.Name,
				Cells: columns(terminalText(j.Name), state, terminalText(source), count, j.rule(), color, sourceColor)})
		}
	}
	if u.view.Pending == nil && (u.fail2ban.Setup || len(u.fail2ban.Jails) > 0) {
		s.rows = append(s.rows, row{ID: "apply", Text: "Review changes…", Palette: "accent"})
	}
	s.rows = append(s.rows, u.pendingRows()...)
	if u.view.Pending != nil {
		s.keys = strings.ReplaceAll(s.keys, " · Space Toggle", "")
	}
	return s
}

func (u *ui) fail2banJailState(j fail2banJail) (string, string) {
	if value, staged := u.fail2ban.Jails[j.Name]; staged {
		return onOff(value) + " *", "warn"
	}
	switch {
	case j.Error != "":
		return "?", "warn"
	case u.view.Fail2ban.Service != nil && u.view.Fail2ban.Service.Running && !u.view.Fail2ban.RuntimeRead:
		return "?", "warn"
	case j.Active && !j.Enabled:
		return "on !", "warn"
	case j.Enabled && !j.Active:
		return "off !", "warn"
	case j.Enabled:
		return "on", "allow"
	default:
		return "off", "dim"
	}
}

func (j fail2banJail) source() string {
	if j.LiveSource != "" {
		return j.LiveSource
	}
	if j.Journal {
		return "systemd journal"
	}
	if len(j.Paths) > 0 {
		return strings.Join(j.Paths, ", ")
	}
	return "—"
}

func (j fail2banJail) rule() string {
	if j.Retries <= 0 {
		return "—"
	}
	failures := "fails"
	if j.Retries == 1 {
		failures = "fail"
	}
	return fmt.Sprintf("%d %s / %s → %s", j.Retries, failures, fail2banDuration(j.Findtime), fail2banDuration(j.Bantime))
}

func fail2banDuration(seconds int) string {
	switch {
	case seconds == -1:
		return "forever"
	case seconds == 0:
		return "0 s"
	}
	var text []string
	for _, unit := range []struct {
		size int
		name string
	}{{86400, "d"}, {3600, "h"}, {60, "min"}, {1, "s"}} {
		if n := seconds / unit.size; n > 0 {
			text = append(text, fmt.Sprintf("%d %s", n, unit.name))
			seconds %= unit.size
		}
	}
	return strings.Join(text, " ")
}

func (u *ui) toggleJail(name string) {
	j := u.view.Fail2ban.jail(name)
	if j == nil || !jailName.MatchString(name) || j.Error != "" {
		u.err = "The jail configuration is unavailable."
		return
	}
	if _, exists := u.fail2ban.Jails[name]; exists {
		delete(u.fail2ban.Jails, name)
	} else {
		if u.fail2ban.Jails == nil {
			u.fail2ban.Jails = make(map[string]bool)
		}
		u.fail2ban.Jails[name] = !j.Enabled
	}
}

func (u *ui) fail2banSetupScreen(keys string) screen {
	label := "Queue installation"
	var rows []row
	if v := u.view.Fail2ban; v.Service != nil && v.Service.Installed {
		label = "Queue starting and enabling fail2ban"
	} else {
		rows = append(rows, row{Text: "Install the Debian package with the sshd jail using the systemd journal and nftables.", Info: true},
			row{Text: fail2banRollbackNote, Info: true})
	}
	if u.fail2ban.Setup {
		label = "Remove this change"
	}
	rows = append(rows, row{ID: "fail2ban-stage", Text: label})
	if u.fail2ban.Setup {
		rows = append(rows, row{ID: "fail2ban-preview", Text: "Review changes…"})
	}
	return screen{title: "Fail2ban setup", rows: rows, keys: keys}
}

func (u *ui) fail2banJailScreen(name, keys string) screen {
	j := u.view.Fail2ban.jail(name)
	if j == nil {
		return screen{rows: []row{{Text: "This jail is no longer available.", Info: true}}, keys: "Esc Back"}
	}
	status := "inactive"
	if v := u.view.Fail2ban; v.Service != nil && v.Service.Running && !v.RuntimeRead {
		status = "state unknown"
	} else if j.Active {
		status = "running"
	}
	var rows []row
	rows = append(rows, row{Text: "Jail " + status + " · watches " + terminalText(j.source()), Info: true})
	for _, missing := range j.Missing {
		rows = append(rows, row{Text: "⚠ Missing log file: " + terminalText(missing), Palette: "warn", Info: true})
	}
	if j.Error != "" {
		rows = append(rows, row{Text: terminalText(j.Error), Palette: "warn", Info: true})
	}
	rows = append(rows, row{Info: true}, row{Text: "Banned addresses", Info: true, Palette: "dim"})
	switch {
	case j.RuntimeError != "":
		rows = append(rows, row{Text: terminalText(j.RuntimeError), Palette: "warn", Info: true})
	case u.view.Fail2ban.Service.Running && !u.view.Fail2ban.RuntimeRead:
		rows = append(rows, row{Text: "Current bans unavailable.", Info: true, Palette: "warn"})
	case len(j.Bans) == 0:
		rows = append(rows, row{Text: "No current bans.", Info: true})
	default:
		for _, ban := range j.Bans {
			rows = append(rows, row{ID: "fail2ban-ban", Key: ban.Address, Cells: []cell{
				{text: terminalText(ban.Address), width: 39}, {text: "since " + ban.Start}}})
		}
		keys = strings.Replace(keys, "r refresh", "u unban · r refresh", 1)
	}
	if u.view.Pending == nil && j.Error == "" {
		toggle := "Enable jail"
		if value, staged := u.fail2ban.Jails[name]; staged {
			toggle = "Undo queued "
			if value {
				toggle += "enable"
			} else {
				toggle += "disable"
			}
		} else if j.Enabled {
			toggle = "Disable jail"
		}
		rows = append(rows, row{Info: true}, row{ID: "fail2ban-toggle", Text: toggle})
	}
	rows = append(rows, row{Info: true}, row{Text: "Configuration", Info: true, Palette: "dim"})
	for _, name := range []string{"enabled", "backend", "logpath", "journalmatch", "filter", "banaction", "action", "port",
		"protocol", "maxretry", "findtime", "bantime", "bantime.increment", "ignoreip"} {
		if setting, ok := j.Settings[name]; ok {
			value := terminalText(strings.Join(strings.Fields(setting.Value), " "))
			if name == "logpath" && j.Journal {
				value += " · unused by systemd"
			}
			rows = append(rows, row{Text: name + " = " + value, Info: true})
			if setting.File != "" {
				rows = append(rows, row{Text: "  " + terminalText(setting.File), Palette: "dim", Info: true})
			}
		}
	}
	return screen{rows: rows, keys: keys}
}

type banDetailMsg struct {
	jail, address, start string
	matches              []string
	err                  error
}

func (u *ui) selectedBan(address string) (string, *fail2banBan) {
	for _, l := range u.levels {
		if l.kind != "fail2ban-jail" {
			continue
		}
		if j := u.view.Fail2ban.jail(l.key); j != nil {
			for i := range j.Bans {
				if j.Bans[i].Address == address {
					return l.key, &j.Bans[i]
				}
			}
		}
	}
	return "", nil
}

func (u *ui) loadBanDetail(address string) tea.Cmd {
	jail, ban := u.selectedBan(address)
	if ban == nil {
		return nil
	}
	start := ban.Start
	return func() tea.Msg {
		msg := banDetailMsg{jail: jail, address: address, start: start}
		msg.err = fail2banRead(&msg.matches, "matches", jail, address, start)
		return msg
	}
}

func (u *ui) fail2banBanScreen(address, keys string) screen {
	jail, ban := u.selectedBan(address)
	if ban == nil {
		return screen{rows: []row{{Text: "This address is no longer banned.", Info: true}}, keys: "Esc Back"}
	}
	end := ban.End
	if end == "" {
		end = "never"
	}
	rows := []row{
		{Text: "Banned at " + ban.Start + " · ends " + end + " (local time)", Info: true},
		{ID: "fail2ban-unban", Key: address, Text: "Unban " + terminalText(address)},
		{Info: true},
	}
	j := u.view.Fail2ban.jail(jail)
	source := j.LiveSource
	if source == "" {
		source = j.source()
	}
	rows = append(rows, row{Text: "Matched log lines · " + terminalText(source), Palette: "dim", Info: true})
	d := u.banDetail
	switch {
	case d.jail != jail || d.address != address || d.start != ban.Start:
		rows = append(rows, row{Text: "Reading…", Info: true})
	case d.err != nil:
		rows = append(rows, row{Text: "Matched lines unavailable · " + displayError(d.err), Palette: "warn", Info: true})
	case len(d.matches) == 0:
		rows = append(rows, row{Text: "Fail2ban saved no matched lines for this ban.", Info: true})
	default:
		for _, match := range d.matches {
			for _, line := range strings.Split(strings.TrimRight(match, "\r\n"), "\n") {
				rows = append(rows, row{Text: terminalText(line), Info: true})
			}
		}
	}
	return screen{rows: rows, keys: strings.Replace(keys, "r refresh", "u unban · r refresh", 1)}
}

func (u *ui) unbanRow(r row) tea.Cmd {
	if u.view.Proxmox != nil && u.view.Proxmox.ReadOnly != "" {
		u.err = u.view.Proxmox.modeLine()
		return nil
	}
	if r.ID != "fail2ban-ban" && r.ID != "fail2ban-unban" {
		return nil
	}
	jail, ban := u.selectedBan(r.Key)
	if ban == nil {
		return nil
	}
	u.busy = true
	return func() tea.Msg {
		if u.platform.PVEVersion != "" {
			if _, err := writablePVEMembership(); err != nil {
				return viewMsg{err: err}
			}
		}
		if err := unban(jail, r.Key); err != nil {
			return viewMsg{err: err}
		}
		return u.getView(false, "Unbanned "+terminalText(r.Key)+" in "+terminalText(jail)+".")()
	}
}
