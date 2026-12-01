package main

import (
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strings"
	"time"
	"unicode"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"
)

var tabs = []string{"Firewall", "Network", "Ports", "SSH", "fail2ban", "Docker", "History"}

type row struct {
	ID, Text string
	Index    int
}

type ui struct {
	login          loginSession
	sshErr         error
	view           snapshot
	draft          firewall
	ipv6           *bool
	tab, selection int
	width, height  int
	scroll         int
	err, notice    string
	mode           string
	field          row
	buffer         []rune
	cursor         int
	choices        []string
	lan            string
	preview        plan
	loaded, busy   bool
	duoInput       duoCredentials
}

type viewMsg struct {
	view           snapshot
	err            error
	reloadSettings bool
	notice         string
}
type planMsg struct {
	plan plan
	err  error
}
type tickMsg time.Time

func newUI(login loginSession, sshErr error) *ui {
	return &ui{login: login, sshErr: sshErr, width: 100, height: 28}
}

func getView(reload bool, notice string) tea.Cmd {
	return func() tea.Msg {
		v, err := inspect()
		if err == nil {
			v.SSH = inspectSSH()
		}
		return viewMsg{v, err, reload, notice}
	}
}

func afterWork(notice string, work func() error) tea.Cmd {
	return func() tea.Msg {
		if err := work(); err != nil {
			return viewMsg{err: err}
		}
		return getView(true, notice)()
	}
}

func uiTick() tea.Cmd {
	return tea.Tick(time.Second, func(t time.Time) tea.Msg { return tickMsg(t) })
}

func (u *ui) Init() tea.Cmd {
	return tea.Batch(getView(true, ""), uiTick())
}

func (u *ui) Update(message tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := message.(type) {
	case tea.WindowSizeMsg:
		u.width, u.height = msg.Width, msg.Height
	case viewMsg:
		u.busy = false
		priorPending := u.view.Pending != nil
		if msg.err != nil {
			u.err = displayError(msg.err)
			return u, nil
		}
		u.view, u.err, u.loaded = msg.view, "", true
		if msg.notice != "" {
			u.notice = msg.notice
		}
		if msg.reloadSettings {
			u.ipv6 = nil
			if u.view.Firewall != nil {
				u.draft = *u.view.Firewall
				u.draft.Ports = slices.Clone(u.draft.Ports)
				u.draft.Forwards = slices.Clone(u.draft.Forwards)
			} else {
				u.draft = defaults(detectedSSHPort(u.login.ssh))
			}
			if priorPending && u.view.Pending == nil && msg.notice == "" {
				u.notice = "Apply is no longer pending. Check History for its outcome."
			}
		}
	case planMsg:
		u.busy = false
		if msg.err != nil {
			u.err = displayError(msg.err)
			return u, nil
		}
		u.mode, u.scroll, u.preview = "preview", 0, msg.plan
	case tickMsg:
		if p := u.view.Pending; p != nil && remaining(p) == 0 && !u.busy {
			u.busy = true
			return u, tea.Batch(uiTick(), getView(true, ""))
		}
		return u, uiTick()
	case tea.KeyPressMsg:
		return u, u.key(msg)
	case tea.PasteMsg:
		if !u.busy && u.mode == "edit" {
			u.insertText(msg.Content)
		}
	}
	return u, nil
}

func (u *ui) key(msg tea.KeyPressMsg) tea.Cmd {
	key := msg.String()
	if key == "ctrl+c" {
		return tea.Quit
	}
	if u.busy {
		return nil
	}
	if u.mode != "" {
		if key == "esc" {
			if u.mode == "diff" {
				u.mode = "preview"
			} else {
				u.clearDuoInput()
				if u.preview.SSH != nil {
					clear(u.preview.SSH.credential)
				}
				u.preview = plan{}
				u.mode = ""
			}
			u.scroll = 0
			return nil
		}
		return u.modalKey(key, msg.Text)
	}
	u.err = ""
	switch strings.ToLower(key) {
	case "q":
		return tea.Quit
	case "r":
		u.busy = true
		return getView(true, "Refreshed")
	case "left", "right":
		next := 1
		if key == "left" {
			next = len(tabs) - 1
		}
		u.tab, u.selection = (u.tab+next)%len(tabs), 0
	case "?":
		u.mode, u.scroll = "help", 0
	}
	if !u.loaded {
		return nil
	}
	rows := u.rows()
	u.selection = min(u.selection, max(0, len(rows)-1))
	switch strings.ToLower(key) {
	case "up":
		u.selection = max(0, u.selection-1)
	case "down":
		u.selection = min(max(0, len(rows)-1), u.selection+1)
	case "a":
		return u.prepare("")
	case "o":
		if u.view.Pending == nil {
			u.tab, u.selection = 0, 0
			u.edit(row{ID: "port", Index: -1}, "")
		}
	case "l":
		if u.view.Pending == nil {
			u.mode = "lock"
		}
	case "c":
		if u.view.Pending != nil {
			u.mode = "confirm"
		}
	case "enter", "space":
		if len(rows) != 0 {
			return u.selectRow(rows[u.selection], key == "space")
		}
	}
	return nil
}

func (u *ui) rows() []row {
	switch u.tab {
	case 0:
		ssh := "SSH allowance · " + onOff(u.draft.SSH)
		rows := []row{
			{ID: "deny", Text: "Default deny incoming · " + onOff(u.draft.Deny)},
			{ID: "ssh", Text: ssh},
			{ID: "ssh-port", Text: fmt.Sprintf("  SSH port · %d/tcp", u.draft.SSHPort)},
			{ID: "ssh-source", Text: "  SSH source · " + sourceName(u.draft.SSHSource)},
			{ID: "ping", Text: "Allow ping · " + onOff(u.draft.Ping)},
		}
		for i, p := range u.draft.Ports {
			rows = append(rows, row{"port", "Open " + p.String(), i})
		}
		rows = append(rows, row{ID: "port", Text: "Add open port", Index: -1})
		for i, f := range u.draft.Forwards {
			rows = append(rows, row{"forward", "Forward " + f.Listen.String() + " → " + f.Target.String(), i})
		}
		return append(rows, row{ID: "forward", Text: "Add port forward", Index: -1}, row{ID: "apply", Text: "Apply"})
	case 1:
		rows := []row{}
		for i, nic := range u.view.Networks {
			rows = append(rows, row{"nic", nic.String(), i})
		}
		nat := "NAT · off"
		if u.draft.NAT != (natPair{}) {
			nat = "NAT · " + u.draft.NAT.LAN + " → " + u.draft.NAT.WAN
		}
		ipv6 := u.view.IPv6
		if u.ipv6 != nil {
			ipv6 = !*u.ipv6
		}
		return append(rows,
			row{ID: "nat", Text: nat},
			row{ID: "ipv6", Text: "IPv6 · " + onOff(ipv6)},
			row{ID: "apply", Text: "Apply"})
	case 2:
		var rows []row
		for i, l := range u.view.Ports.Listeners {
			label := l.Access
			if l.Published && !l.Addr.IsLoopback() {
				label = "⚠ " + label
			}
			rows = append(rows, row{"listener", fmt.Sprintf("%-10s %-22s  %s  ·  %s", l.Port, l.Addr, label, l.Owner), i})
		}
		if len(rows) == 0 {
			rows = append(rows, row{Text: "No listening ports found"})
		}
		if u.view.Ports.Docker != "" {
			rows = append(rows, row{Text: "Docker · " + u.view.Ports.Docker})
		}
		for _, network := range u.view.Ports.Networks {
			rows = append(rows, row{Text: "Docker network · " + network})
		}
		if u.view.Ports.Error != "" {
			rows = append(rows, row{Text: u.view.Ports.Error})
		}
		return rows
	case 3:
		s := u.view.SSH
		if s.Error != "" {
			return []row{{Text: s.Error}}
		}
		activation := "ssh.service · service activation"
		if s.Socket {
			activation = "ssh.socket · socket activation"
		}
		duo := onOff(s.Duo)
		if s.Duo && !s.ManagedDuo {
			duo += " · managed in /etc/pam.d/sshd"
		}
		rows := []row{
			{ID: "sshd-port", Text: "SSH ports · " + sshPortsText(s.Ports) + " · " + activation},
			{ID: "sshd-root", Text: "Root login · " + s.Root},
			{ID: "sshd-users", Text: "All users · " + s.Users},
			{ID: "sshd-duo", Text: "Duo · " + duo},
			{Text: "Login · " + s.Login},
		}
		for _, conflict := range s.Conflicts {
			rows = append(rows, row{Text: "Conflicting SSH setting · " + terminalText(conflict)})
		}
		return rows
	case 6:
		var rows []row
		for i, h := range u.view.History {
			line := fmt.Sprintf("%s  ·  %s  ·  %s  ·  %s", h.Time.Local().Format("2006-01-02 15:04:05"),
				terminalText(h.User), h.Status, terminalText(h.Summary))
			rows = append(rows, row{"restore", line, i})
		}
		if len(rows) == 0 {
			rows = append(rows, row{Text: "History starts with the original configuration before the first apply."})
		}
		return rows
	default:
		return []row{{Text: tabs[u.tab] + " coming"}}
	}
}

func (u *ui) selectRow(r row, space bool) tea.Cmd {
	switch r.ID {
	case "listener", "nic":
		u.mode, u.field, u.scroll = r.ID, r, 0
		return nil
	case "apply":
		return u.prepare("")
	}
	if u.view.Pending != nil {
		u.err = "An apply is pending."
		return nil
	}
	switch r.ID {
	case "deny":
		u.draft.Deny = !u.draft.Deny
	case "ssh":
		u.draft.SSH = !u.draft.SSH
	case "ping":
		u.draft.Ping = !u.draft.Ping
	case "ssh-port":
		u.edit(r, fmt.Sprint(u.draft.SSHPort))
	case "ssh-source":
		seed := ""
		if u.draft.SSHSource.IsValid() {
			seed = u.draft.SSHSource.String()
		}
		u.edit(r, seed)
	case "sshd-port":
		u.edit(r, "")
	case "sshd-root":
		keys := !u.view.SSH.RootKeys
		return u.prepareSSH(sshRequest{RootKeys: &keys})
	case "sshd-users":
		keys := !u.view.SSH.AllKeys
		return u.prepareSSH(sshRequest{AllKeys: &keys})
	case "sshd-duo":
		if u.view.SSH.Duo {
			return u.prepareSSH(sshRequest{DisableDuo: true})
		}
		u.clearDuoInput()
		u.edit(row{ID: "duo-integration"}, "")
	case "port":
		if r.Index < 0 {
			u.edit(r, "")
		} else if space {
			u.draft.Ports = slices.Delete(u.draft.Ports, r.Index, r.Index+1)
		} else {
			u.edit(r, u.draft.Ports[r.Index].String())
		}
	case "forward":
		if r.Index < 0 {
			u.edit(r, "")
		} else if space {
			u.draft.Forwards = slices.Delete(u.draft.Forwards, r.Index, r.Index+1)
		} else {
			f := u.draft.Forwards[r.Index]
			u.edit(r, f.Listen.String()+" "+f.Target.String())
		}
	case "nat":
		if space && u.draft.NAT != (natPair{}) {
			u.draft.NAT = natPair{}
		} else {
			u.pickInterface("lan")
		}
	case "ipv6":
		if u.ipv6 == nil {
			disable := u.view.IPv6
			u.ipv6 = &disable
		} else {
			u.ipv6 = nil
		}
	case "restore":
		return u.prepare(u.view.History[r.Index].ID)
	}
	return nil
}

func (u *ui) edit(r row, value string) {
	u.mode, u.field, u.buffer = "edit", r, []rune(value)
	u.cursor = len(u.buffer)
}

func (u *ui) finishEdit() error {
	value := strings.TrimSpace(string(u.buffer))
	index := u.field.Index
	switch u.field.ID {
	case "ssh-port":
		p, err := parsePort(value)
		if err != nil || p.Protocol != "tcp" {
			return fmt.Errorf("enter a TCP port from 1 to 65535")
		}
		u.draft.SSHPort = p.Number
	case "ssh-source":
		prefix := netip.Prefix{}
		if value != "" {
			parsed, err := netip.ParsePrefix(value)
			if err != nil {
				addr, err := netip.ParseAddr(value)
				if err != nil || addr.Zone() != "" {
					return fmt.Errorf("enter an address, a CIDR prefix, or leave this blank for any source")
				}
				parsed = netip.PrefixFrom(addr, addr.BitLen())
			}
			prefix = parsed.Masked()
		}
		u.draft.SSHSource = prefix
	case "port":
		p, err := parsePort(value)
		if err != nil {
			return err
		}
		if i := slices.Index(u.draft.Ports, p); i >= 0 && i != index {
			return fmt.Errorf("%s is already listed", p)
		}
		if index < 0 {
			u.draft.Ports = append(u.draft.Ports, p)
		} else {
			u.draft.Ports[index] = p
		}
	case "forward":
		fields := strings.Fields(value)
		if len(fields) != 2 {
			return fmt.Errorf("enter a listening port followed by a destination address:port")
		}
		p, err := parsePort(fields[0])
		if err != nil {
			return err
		}
		target, err := netip.ParseAddrPort(fields[1])
		if err != nil || target.Port() == 0 || !target.Addr().Is4() || !target.Addr().IsGlobalUnicast() {
			return fmt.Errorf("enter a unicast IPv4 destination address and port")
		}
		for i, old := range u.draft.Forwards {
			if i != index && old.Listen == p {
				return fmt.Errorf("%s already has a port forward", p)
			}
		}
		f := portForward{p, target}
		if index < 0 {
			u.draft.Forwards = append(u.draft.Forwards, f)
		} else {
			u.draft.Forwards[index] = f
		}
	}
	u.mode = ""
	return nil
}

func (u *ui) pickInterface(mode string) {
	u.mode, u.scroll, u.choices = mode, 0, nil
	for _, nic := range u.view.Networks {
		if nic.Name != "lo" && (mode == "lan" || nic.Name != u.lan) && validInterface(nic.Name) {
			u.choices = append(u.choices, nic.Name)
		}
	}
	if mode == "lan" && len(u.choices) < 2 {
		u.err, u.mode = "NAT needs two non-loopback interfaces.", ""
	}
}

func (u *ui) modalKey(key, value string) tea.Cmd {
	u.err = ""
	switch u.mode {
	case "edit":
		switch key {
		case "enter":
			if u.field.ID == "sshd-port" || strings.HasPrefix(u.field.ID, "duo-") {
				return u.finishSSHEdit()
			}
			if err := u.finishEdit(); err != nil {
				u.err = err.Error()
			}
		case "left":
			u.cursor = max(0, u.cursor-1)
		case "right":
			u.cursor = min(len(u.buffer), u.cursor+1)
		case "home":
			u.cursor = 0
		case "end":
			u.cursor = len(u.buffer)
		case "backspace":
			if u.cursor > 0 {
				u.buffer = slices.Delete(u.buffer, u.cursor-1, u.cursor)
				u.cursor--
			}
		case "delete":
			if u.cursor < len(u.buffer) {
				u.buffer = slices.Delete(u.buffer, u.cursor, u.cursor+1)
			}
		default:
			u.insertText(value)
		}
	case "lan", "wan":
		switch key {
		case "up":
			u.scroll = max(0, u.scroll-1)
		case "down":
			u.scroll = min(len(u.choices)-1, u.scroll+1)
		case "enter":
			choice := u.choices[u.scroll]
			if u.mode == "lan" {
				u.lan = choice
				u.pickInterface("wan")
			} else {
				u.draft.NAT = natPair{u.lan, choice}
				u.mode = ""
			}
		}
	case "preview", "diff", "help", "nic":
		switch strings.ToLower(key) {
		case "up":
			u.scroll = max(0, u.scroll-1)
		case "down":
			u.scroll++
		case "d":
			if u.mode == "preview" {
				u.mode, u.scroll = "diff", 0
			}
		case "enter":
			if u.mode == "preview" {
				p := u.preview
				u.preview = plan{}
				u.mode, u.busy = "", true
				return func() tea.Msg {
					if p.SSH != nil {
						defer clear(p.SSH.credential)
					}
					state, err := startApply(p, u.login)
					if err != nil {
						return viewMsg{err: err}
					}
					notice := "Applied temporarily. Confirm before the countdown ends."
					if state.RequiresSSH {
						notice = "To keep the change, " + state.confirmInstruction() + "."
					}
					return getView(true, notice)()
				}
			}
		}
	case "confirm":
		if key == "enter" && u.sshErr == nil && u.view.Pending != nil &&
			canConfirm(u.view.Pending, u.login.ssh) && u.view.Pending.provenDuo(u.login.ssh) {
			u.mode, u.busy = "", true
			return func() tea.Msg {
				notice, err := confirmApply(u.login.ssh)
				if err != nil {
					return viewMsg{err: err}
				}
				return getView(true, notice)()
			}
		}
	case "lock":
		if key == "enter" {
			u.mode, u.busy = "", true
			return afterWork("Firewall locked until nwall init or reboot.", func() error { return temporaryLock(u.login.ssh) })
		}
	}
	return nil
}

func (u *ui) insertText(value string) {
	for _, r := range value {
		if unicode.IsPrint(r) && len(u.buffer) < 128 {
			u.buffer = slices.Insert(u.buffer, u.cursor, r)
			u.cursor++
		}
	}
}

func (u *ui) prepare(restore string) tea.Cmd {
	if u.sshErr != nil {
		u.err = displayError(u.sshErr)
		return nil
	}
	if u.view.Pending != nil {
		u.mode = "confirm"
		return nil
	}
	u.busy = true
	draft, disabled := u.draft, u.ipv6
	return func() tea.Msg {
		if restore != "" {
			entry, err := readHistory(restore)
			if err != nil {
				return planMsg{err: err}
			}
			p, err := newPlan(nil, nil, &entry, "Restore "+restore, u.login)
			return planMsg{p, err}
		}
		p, err := newPlan(&draft, disabled, nil, "Update firewall and network settings", u.login)
		return planMsg{p, err}
	}
}

func (u *ui) modalView() (string, []string, string, int) {
	switch u.mode {
	case "edit":
		labels := map[string]string{
			"ssh-port": "SSH port", "ssh-source": "SSH source (blank for any source)",
			"port": "Open port (443 or 443/udp)", "forward": "Forward (8443/tcp 192.0.2.10:443)",
			"sshd-port": "New SSH port", "duo-integration": "Duo integration key",
			"duo-secret": "Duo secret key", "duo-host": "Duo API hostname",
		}
		input := string(u.buffer[:u.cursor]) + "▏" + string(u.buffer[u.cursor:])
		if u.field.ID == "duo-secret" {
			input = strings.Repeat("•", u.cursor) + "▏" + strings.Repeat("•", len(u.buffer)-u.cursor)
		}
		return labels[u.field.ID], []string{input}, "← → Move cursor · Enter Save edit · Esc Back", 0
	case "lan", "wan":
		var lines []string
		for i, name := range u.choices {
			lines = append(lines, highlighted(name, i == u.scroll, "text"))
		}
		return "Choose NAT " + strings.ToUpper(u.mode), lines, "↑ ↓ Select · Enter Choose · Esc Back", u.scroll
	case "preview":
		return u.preview.Summary, u.preview.Changes, "↑ ↓ Scroll · Enter Apply · D Diff · Esc Back", u.scroll
	case "diff":
		return "Configuration diff", strings.Split(u.preview.diff(), "\n"),
			"↑ ↓ Scroll · Esc Preview", u.scroll
	case "listener":
		if u.field.Index >= len(u.view.Ports.Listeners) {
			return "Port list refreshed", nil, "Esc Back", 0
		}
		l := u.view.Ports.Listeners[u.field.Index]
		return l.Port.String() + " · " + l.Addr.String(), listenerDetails(l), "Esc Back", 0
	case "nic":
		if u.field.Index >= len(u.view.Networks) {
			return "Interface list refreshed", nil, "Esc Back", 0
		}
		nic := u.view.Networks[u.field.Index]
		lines := nic.Addresses
		if len(lines) == 0 {
			lines = []string{"No addresses"}
		}
		return terminalText(nic.Name) + " · " + nic.State, lines, "↑ ↓ Scroll · Esc Back", u.scroll
	case "confirm":
		p := u.view.Pending
		if p == nil {
			return "Apply finished", nil, "Esc Back", 0
		}
		if u.sshErr != nil {
			return "Confirm the apply", []string{sshSessionText(u.login, u.sshErr)}, "Esc Back", 0
		}
		if !canConfirm(p, u.login.ssh) || !p.provenDuo(u.login.ssh) {
			return "Confirm the apply", []string{"To keep the change, " + p.confirmInstruction() + "."}, "Esc Back", 0
		}
		return "Confirm the apply", []string{"Keep the active rules and save them for boot."}, "Enter Confirm · Esc Back", 0
	case "lock":
		details := []string{"Block inbound host connections until nwall init or reboot.",
			"Established connections to SSH listening ports stay open."}
		return "Lock the firewall", details,
			"Enter Lock · Esc Back", 0
	default:
		return "Keys", []string{
			"← → Tabs · ↑ ↓ Rows · Enter Select or edit",
			"Space toggles switches or removes the selected open port or forward.",
			"A Apply · O Open port · L Lock · R Refresh · Q Quit",
			"Esc returns without applying changes.",
		}, "Esc Back", 0
	}
}

func listenerDetails(l listener) []string {
	return []string{l.Reason, fmt.Sprintf("nwall input counters · %d allowed, %d dropped · since last reload", l.Accepted, l.Dropped)}
}

func (u *ui) View() tea.View {
	status := sshSessionText(u.login, u.sshErr)
	if u.view.Pending != nil {
		status = fmt.Sprintf("Apply pending · %ds left · C Confirm", remaining(u.view.Pending))
	} else if u.view.Locked {
		status = u.view.FirewallStatus
	}
	host := u.view.Host
	if host == "" {
		host = "nwall"
	}
	header := []string{color("accent", host) + "   " + color("dim", status), ""}
	for i, name := range tabs {
		if i == u.tab {
			header[1] += color("selected", " "+name+" ")
		} else {
			header[1] += color("text", " "+name+" ")
		}
	}
	header = append(header, "")
	bottom := "← → Tabs · ↑ ↓ Select · Enter Action · Space Toggle · A Apply · O Open · L Lock · R Refresh · ? Keys · Q Quit"
	var lines, detail []string
	selected := u.selection
	scrollFrom := 0
	if u.mode != "" {
		title, body, keys, scroll := u.modalView()
		header[2] = color("accent", title)
		lines, bottom, selected = body, keys, scroll
		if u.mode != "lan" && u.mode != "wan" {
			scrollFrom = min(scroll, max(0, len(lines)-1))
		}
	} else if u.loaded {
		rows := u.rows()
		for i, r := range rows {
			palette := "text"
			if r.ID == "listener" {
				palette = listenerColor(u.view.Ports.Listeners[r.Index])
			}
			lines = append(lines, highlighted(r.Text, i == selected, palette))
		}
		switch u.tab {
		case 0:
			detail = append(detail, u.view.FirewallStatus+" · output accept")
		case 1:
			detail = append(detail, "IPv4 forwarding in the kernel · "+onOff(u.view.Forwarding))
		case 2:
			bottom = "← → Tabs · ↑ ↓ Select · Enter Details · R Refresh · ? Keys · Q Quit"
			if selected < len(rows) && rows[selected].ID == "listener" {
				detail = append(detail, listenerDetails(u.view.Ports.Listeners[rows[selected].Index])...)
			}
			detail = append(detail, "Host firewall view. Upstream reachability is unknown.")
		case 6:
			bottom = "← → Tabs · ↑ ↓ Select · Enter Restore preview · R Refresh · ? Keys · Q Quit"
		case 3:
			bottom = "← → Tabs · ↑ ↓ Rows · Enter Action · C Confirm · R Refresh · Q Quit"
		case 4, 5:
			bottom = "← → Tabs · R Refresh · ? Keys · Q Quit"
		}
	} else {
		lines = []string{"Reading host state…"}
		bottom = "R Refresh · Q Quit"
	}
	if u.busy {
		detail = append(detail, "Working…")
	} else if u.err != "" {
		for _, line := range strings.Split(u.err, "\n") {
			detail = append(detail, color("warn", line))
		}
	} else if u.notice != "" {
		detail = append(detail, color("dim", u.notice))
	}
	footer := wrapKeys(bottom, max(9, u.width-2))
	room := max(1, u.height-len(header)-len(detail)-len(footer)-1)
	if u.mode == "" || u.mode == "lan" || u.mode == "wan" {
		scrollFrom = max(0, min(selected-room/2, len(lines)-room))
	}
	output := append(header, lines[scrollFrom:min(len(lines), scrollFrom+room)]...)
	for len(output) < u.height-len(detail)-len(footer)-1 {
		output = append(output, "")
	}
	output = append(output, detail...)
	for _, line := range footer {
		output = append(output, color("bar", " "+line+" "))
	}
	for i, line := range output {
		output[i] = ansi.Truncate(line, max(1, u.width), "")
	}
	view := tea.NewView(strings.Join(output, "\n"))
	view.AltScreen = true
	return view
}

func displayError(err error) string {
	lines := strings.Split(err.Error(), "\n")
	for i := range lines {
		lines[i] = terminalText(lines[i])
	}
	return strings.Join(lines, "\n")
}

func wrapKeys(keys string, width int) []string {
	var lines []string
	line := ""
	for _, label := range strings.Split(keys, " · ") {
		if line != "" && ansi.StringWidth(line+" · "+label) > width {
			lines = append(lines, line)
			line = ""
		}
		if line != "" {
			line += " · "
		}
		line += label
	}
	return append(lines, line)
}

func highlighted(label string, selected bool, palette string) string {
	if selected {
		if palette == "text" {
			palette = "selected"
		}
		return color(palette, "› "+label)
	}
	return color(palette, "  "+label)
}

func listenerColor(l listener) string {
	switch l.Access {
	case "Allowed by host firewall":
		return "allow"
	case "Blocked":
		return "block"
	case "Local only":
		return "local"
	default:
		return "warn"
	}
}

func color(name, value string) string {
	type style struct {
		rgb, fallback string
		background    bool
	}
	colors := map[string]style{
		"text": {"131;148;150", "244", false}, "dim": {"88;110;117", "240", false},
		"accent": {"38;139;210", "33", false}, "selected": {"42;161;152", "37", false},
		"allow": {"133;153;0", "64", false}, "local": {"42;161;152", "37", false},
		"block": {"220;50;47", "160", false}, "warn": {"203;75;22", "166", false},
		"bar": {"7;54;66", "235", true},
	}
	c := colors[name]
	prefix := "38"
	if c.background {
		prefix = "48"
	}
	profile := os.Getenv("COLORTERM")
	if os.Getenv("TMUX") == "" && (profile == "truecolor" || profile == "24bit") {
		return "\x1b[" + prefix + ";2;" + c.rgb + "m" + value + "\x1b[0m"
	}
	return "\x1b[" + prefix + ";5;" + c.fallback + "m" + value + "\x1b[0m"
}
