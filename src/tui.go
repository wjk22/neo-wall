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

var tabs = []string{"Status", "Firewall", "Network", "Ports", "SSH", "fail2ban", "Docker", "History"}

var pbsHTTPS = port{"tcp", 8007}

const (
	tabStatus = iota
	tabFirewall
	tabNetwork
	tabPorts
	tabSSH
	tabFail2ban
	tabDocker
	tabHistory
)

// A cell is one column of a row. Width 0 takes the rest of the line.
type cell struct {
	text, palette string
	width         int
	right         bool
}

type row struct {
	ID, Text string
	Index    int
	Key      string
	Cells    []cell
	Palette  string
	Info     bool // shown, but the selection skips it
	NoWrap   bool // cut with … instead of wrapping, as in a diff
}

// A level is one step below a tab's list: a detail view, an editor or a
// preview. Esc and ← remove the top level; the tab's list is below them all.
type level struct {
	kind, key   string
	index       int
	sel, scroll int
	focus       int
}

type screen struct {
	title  string
	header []cell
	rows   []row
	sel    int
	scroll int
	keys   string
	notes  []string
}

type historyDetail struct {
	changes []string
	diff    string
	err     string
}

type ui struct {
	platform      hostPlatform
	login         loginSession
	sshErr        error
	view          snapshot
	draft         firewall
	pveEdits      []pveEdit
	ipv6          *bool
	fail2ban      fail2banRequest
	banDetail     banDetailMsg
	tab           int
	tabFocus      bool
	selections    [8]int
	levels        []level
	width, height int
	err, notice   string
	field         row
	buffer        []rune
	cursor        int
	nat           natPair
	preview       plan
	loaded, busy  bool
	duoInput      duoCredentials
	sshDetail     map[string][]row
	history       map[string]historyDetail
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
type historyDetailMsg struct {
	id     string
	detail historyDetail
}
type tickMsg time.Time

func newUI(login loginSession, sshErr error) *ui {
	return &ui{login: login, sshErr: sshErr, width: 100, height: 28,
		sshDetail: map[string][]row{}, history: map[string]historyDetail{}}
}

func (u *ui) getView(reload bool, notice string) tea.Cmd {
	return func() tea.Msg {
		if u.platform.PVEVersion != "" {
			v := inspectProxmox(u.platform)
			v.SSH = inspectSSH()
			v.Fail2ban = inspectFail2ban()
			err := inspectPVEHistory(&v)
			return viewMsg{view: v, err: err, notice: notice, reloadSettings: reload}
		}
		v, err := inspect()
		if err == nil {
			v.SSH = inspectSSH()
			v.Fail2ban = inspectFail2ban()
		}
		return viewMsg{v, err, reload, notice}
	}
}

func (u *ui) afterWork(notice string, work func() error) tea.Cmd {
	return func() tea.Msg {
		if err := work(); err != nil {
			return viewMsg{err: err}
		}
		return u.getView(true, notice)()
	}
}

func uiTick() tea.Cmd {
	return tea.Tick(time.Second, func(t time.Time) tea.Msg { return tickMsg(t) })
}

func (u *ui) Init() tea.Cmd {
	return tea.Batch(u.getView(true, ""), uiTick())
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
			u.fail2ban = fail2banRequest{}
			u.pveEdits = nil
			if u.platform.PVEVersion == "" {
				var relay relayView
				if u.view.Pending == nil {
					relay = u.view.Docker.Relay
				}
				u.draft = firewallProposal(u.live(), u.login.ssh, relay)
			}
			if priorPending && u.view.Pending == nil && msg.notice == "" {
				u.notice = "Apply is no longer pending. Check History for its outcome."
			}
		}
		return u, u.reloadDetail()
	case planMsg:
		u.busy = false
		if msg.err != nil {
			u.err = displayError(msg.err)
			return u, nil
		}
		for u.kind() == "edit" {
			u.pop()
		}
		u.preview = msg.plan
		u.push(level{kind: "preview", sel: -1})
	case sshDetailMsg:
		u.sshDetail[msg.key] = msg.rows
	case historyDetailMsg:
		u.history[msg.id] = msg.detail
	case banDetailMsg:
		if u.kind() == "fail2ban-ban" && u.top().key == msg.address {
			jail, ban := u.selectedBan(msg.address)
			if ban != nil && jail == msg.jail && ban.Start == msg.start {
				u.banDetail = msg
			}
		}
	case tickMsg:
		if p := u.view.Pending; p != nil && remaining(p) == 0 && !u.busy {
			u.busy = true
			return u, tea.Batch(uiTick(), u.getView(true, ""))
		}
		return u, uiTick()
	case tea.KeyPressMsg:
		return u, u.key(msg)
	case tea.PasteMsg:
		if !u.busy && u.kind() == "edit" {
			u.insertText(msg.Content)
		}
	}
	return u, nil
}

// reloadDetail reads the open SSH or History detail again after a refresh.
func (u *ui) reloadDetail() tea.Cmd {
	if l := u.top(); l != nil && l.kind == "fail2ban-ban" {
		return u.loadBanDetail(l.key)
	}
	for _, l := range u.levels {
		switch l.kind {
		case "ssh":
			return loadSSHDetail(l.key, u.view.SSH.Socket)
		case "history":
			return loadHistoryDetail(l.key, u.view.History)
		}
	}
	return nil
}

func (u *ui) kind() string {
	if len(u.levels) == 0 {
		return ""
	}
	return u.levels[len(u.levels)-1].kind
}

func (u *ui) top() *level {
	if len(u.levels) == 0 {
		return nil
	}
	return &u.levels[len(u.levels)-1]
}

func (u *ui) push(l level) {
	u.tabFocus = false
	u.levels = append(u.levels, l)
}

// pop goes back exactly one level. It never changes the configuration.
func (u *ui) pop() {
	switch u.kind() {
	case "":
		u.tabFocus = true
		return
	case "edit":
		u.clearDuoInput()
	case "preview":
		if u.preview.SSH != nil {
			clear(u.preview.SSH.credential)
		}
		u.preview = plan{}
	}
	u.levels = u.levels[:len(u.levels)-1]
}

func (u *ui) switchTab(step int) {
	for len(u.levels) > 0 {
		u.pop()
	}
	u.tab, u.tabFocus = u.nextTab(step), false
}

func (u *ui) nextTab(step int) int {
	if u.platform.PVEVersion != "" {
		i := slices.Index(pveTabs, u.tab)
		return pveTabs[(i+step+len(pveTabs))%len(pveTabs)]
	}
	return (u.tab + step + len(tabs)) % len(tabs)
}

func (u *ui) key(msg tea.KeyPressMsg) tea.Cmd {
	key := msg.String()
	if key == "ctrl+c" {
		return tea.Quit
	}
	if u.busy {
		return nil
	}
	switch key {
	case "shift+left", "shift+tab":
		u.switchTab(-1)
		return nil
	case "shift+right", "tab":
		u.switchTab(1)
		return nil
	}
	if u.kind() == "edit" {
		return u.editKey(key, msg.Text)
	}
	u.err = ""
	lower := strings.ToLower(key)
	switch {
	case lower == "q":
		return tea.Quit
	case lower == "v":
		return u.openChanges()
	case lower == "a" && u.kind() == "preview":
		return u.levelAction(row{ID: "apply-now"}, true)
	}
	if u.browsing() {
		switch lower {
		case "r":
			u.busy = true
			return u.getView(true, "Refreshed")
		case "?":
			if u.platform.PVEVersion == "" {
				u.push(level{kind: "help"})
			}
			return nil
		case "c":
			if u.view.Pending != nil {
				u.push(level{kind: "confirm", sel: -1})
			}
			return nil
		}
	}
	if u.tabFocus {
		switch key {
		case "left":
			u.tab = u.nextTab(-1)
		case "right":
			u.tab = u.nextTab(1)
		case "down", "enter":
			u.tabFocus = false
		}
		return nil
	}
	s := u.screen()
	sel := s.sel
	if u.kind() == "nat" && sel == 0 && (key == "left" || key == "right") {
		u.top().focus = 0
		if key == "right" {
			u.top().focus = 1
		}
		return nil
	}
	if key == "esc" || key == "left" {
		u.pop()
		return nil
	}
	if !u.loaded {
		return nil
	}
	switch key {
	case "up":
		if u.fail2banDetail() {
			u.setSel(max(0, sel-1))
		} else if sel < 0 {
			u.setScroll(s.scroll - 1)
		} else if next := move(s.rows, sel, -1); next != sel {
			u.setSel(next)
		} else if len(u.levels) == 0 {
			u.tabFocus = true
		}
		return nil
	case "down":
		if u.fail2banDetail() {
			u.setSel(min(len(s.rows)-1, sel+1))
		} else if sel < 0 {
			u.setScroll(s.scroll + 1)
		} else {
			u.setSel(move(s.rows, sel, 1))
		}
		return nil
	}
	if len(u.levels) == 0 {
		return u.listKey(lower, s)
	}
	if u.kind() == "preview" && lower == "d" {
		u.push(level{kind: "diff"})
		return nil
	}
	if lower == "u" && u.kind() == "fail2ban-ban" {
		return u.unbanRow(row{ID: "fail2ban-unban", Key: u.top().key})
	}
	if lower == "u" && sel >= 0 && u.kind() == "fail2ban-jail" {
		return u.unbanRow(s.rows[sel])
	}
	if key == "space" && sel >= 0 && slices.Contains([]string{"docker-toggle", "docker-remove", "relay-toggle", "pve-option", "pve-port-toggle"}, s.rows[sel].ID) {
		return u.levelAction(s.rows[sel], true)
	}
	if (key == "enter" || key == "right") && sel >= 0 {
		return u.levelAction(s.rows[sel], key == "enter")
	}
	return nil
}

// openChanges opens the change preview from any tab and level, on top of
// where you are, so Esc comes back there.
func (u *ui) openChanges() tea.Cmd {
	switch u.kind() {
	case "preview":
		return nil
	case "diff":
		u.pop()
		return nil
	}
	return u.prepare("")
}

// browsing is true where the global letters work: the tab bar, the lists
// and the read-only detail views.
func (u *ui) browsing() bool {
	switch u.kind() {
	case "", "port", "nic", "ssh", "history", "history-diff", "pve-scope", "pve-config", "fail2ban-jail", "fail2ban-ban",
		"docker-container", "docker-network", "docker-port", "relay-port":
		return true
	}
	return false
}

func (u *ui) setSel(sel int) {
	if l := u.top(); l != nil {
		l.sel = sel
	} else {
		u.selections[u.tab] = sel
	}
}

func (u *ui) setScroll(scroll int) {
	if l := u.top(); l != nil {
		l.scroll = max(0, scroll)
	}
}

func move(rows []row, sel, step int) int {
	for i := sel + step; i >= 0 && i < len(rows); i += step {
		if !rows[i].Info {
			return i
		}
	}
	return sel
}

// clampSel keeps a selection on a selectable row, or returns -1 when the
// rows are read-only.
func clampSel(rows []row, sel int) int {
	if sel >= 0 && sel < len(rows) && !rows[sel].Info {
		return sel
	}
	if sel >= len(rows) {
		sel = len(rows) - 1
	}
	if sel < 0 {
		sel = 0
	}
	for i := sel; i < len(rows); i++ {
		if !rows[i].Info {
			return i
		}
	}
	for i := sel; i >= 0; i-- {
		if i < len(rows) && !rows[i].Info {
			return i
		}
	}
	return -1
}

func (u *ui) listKey(key string, s screen) tea.Cmd {
	switch key {
	case "o":
		if u.tab == tabFirewall && u.view.Pending == nil {
			if u.platform.PVEVersion != "" {
				u.pveAction(row{ID: "pve-open", Index: int(pveNode)}, true)
			} else {
				u.edit(row{ID: "port", Index: -1}, "")
			}
		}
	case "l":
		if u.platform.PVEVersion == "" && u.tab == tabFirewall && u.view.Pending == nil {
			u.push(level{kind: "lock", sel: -1})
		}
	case "enter", "right", "space":
		if s.sel >= 0 {
			return u.listAction(s.rows[s.sel], key)
		}
	}
	return nil
}

// listAction handles a row of a tab's list. Enter selects, → only opens a
// deeper level, and Space toggles or removes.
func (u *ui) listAction(r row, key string) tea.Cmd {
	opens := key != "space"
	switch r.ID {
	case "goto":
		if opens {
			u.switchTab(r.Index - u.tab)
		}
		return nil
	case "pve-scope":
		if opens {
			u.push(level{kind: "pve-scope", index: r.Index, sel: -1})
		}
		return nil
	case "pve-open":
		u.pveAction(r, key == "enter")
		return nil
	case "pending":
		if opens {
			u.push(level{kind: "confirm", sel: -1})
		}
		return nil
	case "apply":
		if opens {
			return u.prepare("")
		}
		return nil
	case "port-group":
		if opens {
			u.push(level{kind: "port", key: r.Key, sel: -1})
		}
		return nil
	case "nic":
		if opens {
			u.push(level{kind: "nic", key: r.Key, sel: -1})
		}
		return nil
	case "ssh-setting":
		if opens {
			u.push(level{kind: "ssh", key: r.Key, sel: -1})
			return loadSSHDetail(r.Key, u.view.SSH.Socket)
		}
		return nil
	case "fail2ban-jail":
		if opens {
			u.push(level{kind: "fail2ban-jail", key: r.Key, sel: -1})
		} else if u.view.Pending == nil {
			u.toggleJail(r.Key)
		}
		return nil
	case "docker-container", "docker-network", "docker-port":
		if opens {
			u.push(level{kind: r.ID, key: r.Key, index: r.Index, sel: -1})
		}
		return nil
	case "fail2ban-setup":
		if opens {
			u.push(level{kind: "fail2ban-setup", sel: -1})
		} else if u.view.Pending == nil {
			u.fail2ban.Setup = !u.fail2ban.Setup
		}
		return nil
	case "history":
		if opens {
			u.push(level{kind: "history", key: r.Key, sel: -1})
			return loadHistoryDetail(r.Key, u.view.History)
		}
		return nil
	case "":
		return nil
	}
	if key == "right" && (r.ID == "deny" || r.ID == "ssh" || r.ID == "ping" || r.ID == "ipv6") {
		return nil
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
	case "relay-port":
		if opens {
			u.push(level{kind: r.ID, key: r.Key, sel: -1})
		} else {
			u.toggleRelay(r.Key)
		}
	case "pbs-port":
		if key != "right" {
			if i := slices.Index(u.draft.Ports, pbsHTTPS); i >= 0 {
				u.draft.Ports = without(u.draft.Ports, i)
			} else {
				at := len(u.draft.Ports)
				if current := u.live(); current != nil {
					if i := slices.Index(current.Ports, pbsHTTPS); i >= 0 {
						at = min(at, i)
					}
				}
				u.draft.Ports = slices.Insert(u.draft.Ports, at, pbsHTTPS)
			}
		}
	case "ssh-port":
		if opens {
			u.edit(r, fmt.Sprint(u.draft.SSHPort))
		}
	case "ssh-source":
		if opens {
			seed := ""
			if u.draft.SSHSource.IsValid() {
				seed = u.draft.SSHSource.String()
			}
			u.edit(r, seed)
		}
	case "port", "forward":
		switch {
		case r.Index < 0 && opens:
			u.edit(r, "")
		case r.Index < 0:
		case !opens && r.ID == "port":
			u.draft.Ports = without(u.draft.Ports, r.Index)
		case !opens:
			u.draft.Forwards[r.Index].Off = !u.draft.Forwards[r.Index].Off
		case r.ID == "port":
			u.push(level{kind: "open-port", index: r.Index, sel: -1})
		default:
			u.push(level{kind: "forward-item", index: r.Index, sel: -1})
		}
	case "lock":
		if opens {
			u.push(level{kind: "lock", sel: -1})
		}
	case "nat":
		if !opens && u.draft.NAT != (natPair{}) {
			u.draft.NAT = natPair{}
		} else if len(u.natCards("")) < 2 {
			u.err = "NAT needs two non-loopback interfaces."
		} else {
			u.nat = u.draft.NAT
			u.push(level{kind: "nat", sel: -1})
		}
	case "ipv6":
		if u.ipv6 == nil {
			disable := u.view.IPv6
			u.ipv6 = &disable
		} else {
			u.ipv6 = nil
		}
	}
	return nil
}

// levelAction handles a selectable row inside a level. → opens the next
// level but never changes anything; only Enter acts.
func (u *ui) levelAction(r row, enter bool) tea.Cmd {
	switch r.ID {
	case "pve-config", "pve-option", "pve-open", "pve-port-toggle":
		u.pveAction(r, enter)
		return nil
	case "docker-port":
		u.push(level{kind: r.ID, key: r.Key, index: r.Index, sel: -1})
		return nil
	case "docker-toggle", "docker-remove":
		if enter && u.view.Pending == nil {
			u.changeDockerBlock(r.Key, r.ID == "docker-remove")
		}
		return nil
	case "relay-port":
		u.push(level{kind: r.ID, key: r.Key, sel: -1})
		return nil
	case "relay-toggle":
		if enter && u.view.Pending == nil {
			u.toggleRelay(r.Key)
		}
		return nil
	case "fail2ban-ban":
		u.push(level{kind: "fail2ban-ban", key: r.Key, sel: -1})
		return u.loadBanDetail(r.Key)
	case "fail2ban-unban":
		if enter {
			return u.unbanRow(r)
		}
		return nil
	case "fail2ban-toggle":
		if enter && u.view.Pending == nil {
			u.toggleJail(u.top().key)
		}
		return nil
	case "fail2ban-stage":
		if enter && u.view.Pending == nil {
			u.fail2ban.Setup = !u.fail2ban.Setup
		}
		return nil
	case "fail2ban-preview":
		return u.prepare("")
	case "show-diff":
		u.push(level{kind: "diff"})
		return nil
	case "history-diff":
		u.push(level{kind: "history-diff", key: r.Key})
		return nil
	case "restore":
		return u.prepare(r.Key)
	case "nat-pair":
		side := "lan"
		if u.top().focus == 1 {
			side = "wan"
		}
		u.push(level{kind: "nat-pick", key: side, sel: -1})
		return nil
	}
	if enter {
		switch r.ID {
		case "apply-now":
			p := u.preview
			u.preview = plan{}
			u.levels, u.busy = nil, true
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
				return u.getView(true, notice)()
			}
		case "confirm-now":
			u.pop()
			u.busy = true
			return func() tea.Msg {
				notice, err := confirmApply(u.login.ssh, u.platform.PVEVersion != "")
				if err != nil {
					return viewMsg{err: err}
				}
				return u.getView(true, notice)()
			}
		case "lock-now":
			u.pop()
			u.busy = true
			return u.afterWork("Firewall locked until nwall init or reboot.", func() error { return temporaryLock(u.login.ssh) })
		}
	}
	if u.view.Pending != nil {
		u.err = "An apply is pending."
		return nil
	}
	switch {
	case r.ID == "port-edit":
		u.edit(row{ID: "port", Index: r.Index}, u.draft.Ports[r.Index].String())
		return nil
	case r.ID == "forward-edit":
		f := u.draft.Forwards[r.Index]
		u.edit(row{ID: "forward", Index: r.Index}, strings.TrimSpace(f.Listen.String()+" "+f.Target.String()+" "+f.Name))
		return nil
	case r.ID == "sshd-port":
		u.edit(row{ID: "sshd-port"}, "")
		return nil
	case r.ID == "sshd-duo" && !u.view.SSH.Duo:
		u.clearDuoInput()
		u.edit(row{ID: "duo-integration"}, "")
		return nil
	case !enter:
		return nil
	}
	switch r.ID {
	case "nat-card":
		if u.top().key == "lan" {
			u.nat.LAN = r.Key
		} else {
			u.nat.WAN = r.Key
		}
		u.pop()
		if u.nat.LAN != "" && u.nat.WAN != "" {
			u.draft.NAT = u.nat
		}
	case "nat-off":
		u.draft.NAT, u.nat = natPair{}, natPair{}
		u.pop()
	case "port-remove":
		u.draft.Ports = without(u.draft.Ports, r.Index)
		u.pop()
	case "forward-remove":
		u.draft.Forwards = without(u.draft.Forwards, r.Index)
		u.pop()
	case "sshd-root":
		keys := !u.view.SSH.RootKeys
		return u.prepareSSH(sshRequest{RootKeys: &keys})
	case "sshd-users":
		keys := !u.view.SSH.AllKeys
		return u.prepareSSH(sshRequest{AllKeys: &keys})
	case "sshd-duo":
		return u.prepareSSH(sshRequest{DisableDuo: true})
	}
	return nil
}

func (u *ui) editKey(key, value string) tea.Cmd {
	u.err = ""
	switch key {
	case "esc":
		u.pop()
	case "enter":
		if u.field.ID == "sshd-port" || strings.HasPrefix(u.field.ID, "duo-") {
			return u.finishSSHEdit()
		}
		if u.field.ID == "pve-port" {
			if err := u.finishPVEPort(); err != nil {
				u.err = displayError(err)
			}
			return nil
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
	return nil
}

func (u *ui) edit(r row, value string) {
	u.field, u.buffer = r, []rune(value)
	u.cursor = len(u.buffer)
	if u.kind() == "edit" {
		*u.top() = level{kind: "edit"}
	} else {
		u.push(level{kind: "edit"})
	}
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
		listen, rest, found := strings.Cut(value, " ")
		if !found {
			return fmt.Errorf("enter a listening port, a destination address:port and an optional name")
		}
		p, err := parsePort(listen)
		if err != nil {
			return err
		}
		destination, name, _ := strings.Cut(strings.TrimSpace(rest), " ")
		target, err := netip.ParseAddrPort(destination)
		if err != nil || target.Port() == 0 || !target.Addr().Is4() || !target.Addr().IsGlobalUnicast() {
			return fmt.Errorf("enter a unicast IPv4 destination address and port")
		}
		name = strings.TrimSpace(name)
		if err := validateForwardName(name); err != nil {
			return err
		}
		for i, old := range u.draft.Forwards {
			if i == index {
				continue
			}
			if old.Listen == p {
				return fmt.Errorf("%s already has a port forward", p)
			}
			if name != "" && strings.EqualFold(name, old.Name) {
				return fmt.Errorf("port forward name %q is already in use", name)
			}
		}
		f := portForward{Listen: p, Target: target, Name: name}
		if index < 0 {
			u.draft.Forwards = append(u.draft.Forwards, f)
		} else {
			f.Off = u.draft.Forwards[index].Off
			u.draft.Forwards[index] = f
		}
	}
	u.pop()
	if k := u.kind(); k == "open-port" || k == "forward-item" {
		u.pop()
	}
	return nil
}

// natCards lists the cards NAT can use, leaving out the one picked for the
// other side.
func (u *ui) natCards(other string) []nicView {
	var cards []nicView
	for _, nic := range u.view.Networks {
		if nic.Name != "lo" && nic.Name != other && validInterface(nic.Name) {
			cards = append(cards, nic)
		}
	}
	return cards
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
	if u.platform.PVEVersion != "" {
		if restore != "" {
			u.err = "Use the Proxmox firewall controls to make a new change."
			return nil
		}
		return u.preparePVE()
	}
	if u.view.Pending != nil {
		u.push(level{kind: "confirm", sel: -1})
		return nil
	}
	u.busy = true
	draft, disabled, fail2ban, relay := u.draft, u.ipv6, u.fail2ban, u.view.Docker.Relay
	hasFail2banChanges := fail2ban.Setup || len(fail2ban.Jails) > 0
	onlyFail2ban := hasFail2banChanges && disabled == nil && len(firewallChanges(u.live(), &draft)) == 0
	if _, bundled := fail2ban.Jails["nwall-pbs"]; bundled && u.view.PBS && u.tab == tabFail2ban && disabled == nil {
		// Enabling the PBS jail on a new host must not activate nwall's
		// proposed default-deny firewall and cut off the web interface.
		automatic := firewallProposal(u.live(), u.login.ssh, relay)
		onlyFail2ban = len(firewallChanges(&automatic, &draft)) == 0
	}
	return func() tea.Msg {
		if restore != "" {
			entry, err := readHistory(restore)
			if err != nil {
				return planMsg{err: err}
			}
			p, err := newPlan(nil, nil, &entry, "Restore "+restore, u.login, relay)
			return planMsg{p, err}
		}
		var p plan
		var err error
		if onlyFail2ban {
			p, err = newServicePlan("Update fail2ban")
		} else {
			summary := "Update firewall and network settings"
			if hasFail2banChanges {
				summary = "Update fail2ban, firewall and network settings"
			}
			p, err = newPlan(&draft, disabled, nil, summary, u.login, relay)
		}
		if err == nil {
			err = p.setFail2ban(fail2ban, u.login)
		}
		return planMsg{p, err}
	}
}

// Lists

const keysBrowse = "← Tab bar · Shift ← → Switch tab · r refresh · ? keys · q quit"

func (u *ui) screen() screen {
	if l := u.top(); l != nil {
		s := u.levelScreen(*l)
		s.rows = u.wrapRows(s.rows)
		if s.sel == -2 {
			s.sel = -1
		} else if u.fail2banDetail() {
			s.sel = min(len(s.rows)-1, max(0, l.sel))
		} else {
			s.sel = clampSel(s.rows, u.top().sel)
		}
		if s.sel < 0 {
			s.keys = strings.Replace(s.keys, "↑ ↓ Move · Enter Select", "↑ ↓ Scroll", 1)
		}
		s.scroll = u.top().scroll
		return s
	}
	if !u.loaded {
		return screen{rows: []row{{Text: "Reading host state…", Info: true}}, sel: -1, keys: "r refresh · q quit"}
	}
	s := u.listScreen()
	s.rows = u.wrapRows(s.rows)
	s.sel = clampSel(s.rows, u.selections[u.tab])
	if u.tabFocus {
		s.sel = -1
		s.keys = "← → Tabs · ↓ Enter Open the list · r refresh · ? keys · q quit"
		if u.platform.PVEVersion != "" {
			s.keys = "← → Tabs · ↓ Enter Open the list · r refresh · q quit"
		}
	}
	return s
}

// wrapRows wraps long read-only text lines instead of cutting them off.
func (u *ui) wrapRows(rows []row) []row {
	var out []row
	for _, r := range rows {
		if !r.Info || r.NoWrap || len(r.Cells) != 0 || ansi.StringWidth(r.Text) <= u.width-2 {
			out = append(out, r)
			continue
		}
		for i, line := range wrapText(r.Text, u.width-2) {
			next := r
			next.Text = line
			if i > 0 {
				next.Text = "  " + line
			}
			out = append(out, next)
		}
	}
	return out
}

func wrapText(text string, width int) []string {
	return strings.Split(ansi.Wrap(text, max(10, width), " "), "\n")
}

// pendingRows ends every list while an apply waits, so Confirm is reachable
// with the arrows alone.
func (u *ui) pendingRows() []row {
	p := u.view.Pending
	if p == nil {
		return nil
	}
	return []row{{Info: true}, {ID: "pending", Palette: "warn",
		Text: fmt.Sprintf("Apply pending · %d s left · Enter to confirm", remaining(p))}}
}

func (u *ui) listScreen() screen {
	if u.view.Proxmox != nil && (u.tab == tabStatus || u.tab == tabFirewall) {
		return u.proxmoxScreen()
	}
	var s screen
	switch u.tab {
	case tabStatus:
		s.rows = append(u.statusRows(), u.pendingRows()...)
		s.keys = "↑ ↓ Move · Enter Open the tab · " + keysBrowse
	case tabFirewall:
		s.header = []cell{{text: "SETTING", width: 24}, {text: "VALUE", width: 30}, {text: "STATE"}}
		s.rows = append(u.firewallRows(), u.pendingRows()...)
		s.notes = []string{u.view.FirewallStatus + " · output accept"}
		s.keys = "↑ ↓ Move · Enter Select · Space Toggle · o open port · l lock · " + keysBrowse
	case tabNetwork:
		s.header = []cell{{text: "CARD", width: 12}, {text: "STATE", width: 9}, {text: "IPv4"}}
		s.rows = append(u.networkRows(), u.pendingRows()...)
		s.notes = []string{"IPv4 forwarding in the kernel · " + onOff(u.view.Forwarding)}
		s.keys = "↑ ↓ Move · Enter Select · Space Toggle · " + keysBrowse
	case tabPorts:
		s.header = []cell{{text: "PORT", width: 9, right: true}, {text: "ADDRESS", width: 20}, {text: "VERDICT", width: 11},
			{text: "CONN", width: 4, right: true}, {text: "PROCESS"}}
		s.rows = append(u.portRows(), u.pendingRows()...)
		if sel := clampSel(s.rows, u.selections[u.tab]); sel >= 0 && s.rows[sel].ID == "port-group" {
			if g, ok := u.portGroup(s.rows[sel].Key); ok {
				s.notes = append(s.notes, unique(reasons(g.listeners))...)
			}
		}
		s.notes = append(s.notes, "Host firewall view. Upstream reachability is unknown.", "CONN: established connections at last refresh.")
		if u.view.ConnError != "" {
			s.notes = append(s.notes, u.view.ConnError)
		}
		s.keys = "↑ ↓ Move · Enter Details · " + keysBrowse
	case tabSSH:
		s.header = []cell{{text: "SETTING", width: 13}, {text: "VALUE", width: 26}, {text: "NOTE"}}
		s.rows = append(u.sshRows(), u.pendingRows()...)
		s.keys = "↑ ↓ Move · Enter Details · " + keysBrowse
	case tabFail2ban:
		s = u.fail2banList()
	case tabDocker:
		s = u.dockerList()
	case tabHistory:
		s.header = []cell{{text: "TIME", width: 19}, {text: "STATUS", width: 11}, {text: "USER", width: 10}, {text: "SUMMARY"}}
		s.rows = append(u.historyRows(), u.pendingRows()...)
		s.keys = "↑ ↓ Move · Enter Details · " + keysBrowse
	default:
		s.rows = append([]row{{Text: tabs[u.tab] + " coming", Info: true}}, u.pendingRows()...)
		s.keys = keysBrowse
	}
	if u.view.Pending != nil {
		s.keys = strings.Replace(s.keys, "r refresh", "c confirm · r refresh", 1)
	}
	return s
}

func (u *ui) firewallRows() []row {
	d, saved := u.draft, u.live()
	changed := func(same func(firewall) bool) string {
		if u.trying() {
			return ""
		}
		if saved == nil {
			return "not applied"
		}
		if !same(*saved) {
			return "not applied"
		}
		return ""
	}
	setting := func(id, label, value, state string, index int) row {
		return row{ID: id, Index: index, Cells: []cell{{text: label, width: 24}, {text: value, width: 30},
			{text: state, palette: "accent"}}}
	}
	action := func(id, label, value string) row {
		return row{ID: id, Index: -1, Cells: []cell{{text: label, width: 24}, {text: value, palette: "dim"}}}
	}
	rows := []row{
		setting("deny", "Default deny incoming", onOff(d.Deny), changed(func(f firewall) bool { return f.Deny == d.Deny }), 0),
		setting("ssh", "SSH allowance", onOff(d.SSH), changed(func(f firewall) bool { return f.SSH == d.SSH }), 0),
		setting("ssh-port", "  SSH port", fmt.Sprintf("%d/tcp", d.SSHPort), changed(func(f firewall) bool { return f.SSHPort == d.SSHPort }), 0),
		setting("ssh-source", "  SSH source", sourceName(d.SSHSource), changed(func(f firewall) bool { return f.SSHSource == d.SSHSource }), 0),
		setting("ping", "Allow ping", onOff(d.Ping), changed(func(f firewall) bool { return f.Ping == d.Ping }), 0),
	}
	for i, p := range d.Ports {
		if u.view.PBS && p == pbsHTTPS {
			continue
		}
		rows = append(rows, setting("port", "Open port", p.String(), changed(func(f firewall) bool { return slices.Contains(f.Ports, p) }), i))
	}
	if u.view.PBS {
		enabled := slices.Contains(d.Ports, pbsHTTPS)
		rows = append(rows, setting("pbs-port", "Open port · "+onOff(enabled), "Proxmox Backup · 8007",
			changed(func(f firewall) bool { return slices.Contains(f.Ports, pbsHTTPS) == enabled }), 0))
	}
	for _, rule := range d.Relay {
		label := "Open port · " + onOff(rule.Enabled)
		if rule.Kind != relayPublic {
			label = rule.service().String() + " · " + onOff(rule.Enabled)
		}
		r := setting("relay-port", label, rule.name(),
			changed(func(f firewall) bool { return slices.Contains(f.Relay, rule) }), 0)
		r.Key = rule.Kind
		rows = append(rows, r)
	}
	rows = append(rows, action("port", "Add open port…", ""))
	for i, f := range d.Forwards {
		r := row{ID: "forward", Index: i, Cells: []cell{
			{text: terminalText(f.name()), width: min(40, max(24, u.width-56))},
			{text: f.Listen.String() + " → " + f.Target.String(), width: 34},
			{text: onOff(!f.Off), width: 3},
			{text: changed(func(s firewall) bool { return slices.Contains(s.Forwards, f) }), palette: "accent"},
		}}
		if f.Off {
			r.Palette = "dim"
		}
		rows = append(rows, r)
	}
	rows = append(rows, action("forward", "Add port forward…", ""))
	rows = append(rows, action("lock", "Lock the firewall…", "block inbound until init or reboot"))
	return append(rows, action("apply", "Apply…", "preview the changes"))
}

func (u *ui) networkRows() []row {
	var rows []row
	saved := natPair{}
	if live := u.live(); live != nil {
		saved = live.NAT
	}
	for _, nic := range u.view.Networks {
		ipv4, palette := "no IPv4", "dim"
		for _, address := range nic.Addresses {
			if prefix, err := netip.ParsePrefix(address); err == nil && prefix.Addr().Is4() {
				ipv4, palette = address, ""
				break
			}
		}
		rows = append(rows, row{ID: "nic", Key: nic.Name, Cells: []cell{
			{text: terminalText(nic.Name), width: 12}, {text: nic.State, width: 9, palette: statePalette(nic.State)},
			{text: ipv4, palette: palette}}})
	}
	nat, state := "off", ""
	if u.draft.NAT != (natPair{}) {
		nat = u.draft.NAT.LAN + " → " + u.draft.NAT.WAN
	}
	if !u.trying() && (u.live() == nil || u.draft.NAT != saved) {
		state = "not applied"
	}
	ipv6, ipv6State := u.view.IPv6, ""
	if u.ipv6 != nil {
		ipv6, ipv6State = !*u.ipv6, "not applied"
	}
	setting := func(id, label, value, state string) row {
		return row{ID: id, Cells: []cell{{text: label, width: 12}, {text: value, width: 30}, {text: state, palette: "accent"}}}
	}
	apply := row{ID: "apply", Cells: []cell{{text: "Apply…", width: 12}, {text: "preview the changes", palette: "dim"}}}
	return append(rows, row{Info: true}, row{Info: true, Palette: "dim", Cells: []cell{{text: "SETTINGS"}}},
		setting("nat", "NAT", nat, state), setting("ipv6", "IPv6", onOff(ipv6), ipv6State), apply)
}

func statePalette(state string) string {
	switch state {
	case "up":
		return "allow"
	case "down":
		return "dim"
	}
	return "warn"
}

type portGroup struct {
	port      port
	listeners []listener
}

func groupPorts(listeners []listener) []portGroup {
	var groups []portGroup
	for _, l := range listeners {
		if n := len(groups); n > 0 && groups[n-1].port == l.Port {
			groups[n-1].listeners = append(groups[n-1].listeners, l)
		} else {
			groups = append(groups, portGroup{l.Port, []listener{l}})
		}
	}
	return groups
}

func (u *ui) portGroup(key string) (portGroup, bool) {
	for _, g := range groupPorts(u.view.Ports.Listeners) {
		if g.port.String() == key {
			return g, true
		}
	}
	return portGroup{}, false
}

// verdict turns a host firewall verdict into one word and its colour.
func verdict(access string) (string, string) {
	palette := listenerColor(listener{Access: access})
	switch access {
	case "Allowed by host firewall":
		return "allowed", palette
	case "Blocked":
		return "blocked", palette
	case "Local only":
		return "local only", palette
	case "Docker published":
		return "published", palette
	case "Conditional host access":
		return "conditional", palette
	}
	return "uncertain", palette
}

func combinedVerdict(listeners []listener) (string, string) {
	word, palette := "", ""
	for _, l := range listeners {
		w, p := verdict(l.Access)
		if word == "" {
			word, palette = w, p
		} else if w != word {
			return "mixed", "warn"
		}
	}
	return word, palette
}

func (g portGroup) family(family string) (string, string) {
	var listeners []listener
	for _, l := range g.listeners {
		if addressFamily(l.Addr) == family {
			listeners = append(listeners, l)
		}
	}
	if len(listeners) == 0 {
		// nwall does not read IPV6_V6ONLY, so a :: listener may or may not take IPv4.
		if family == "ip" && slices.ContainsFunc(g.listeners, func(l listener) bool { return l.Addr == netip.IPv6Unspecified() }) {
			return "no IPv4 listener · the :: listener may accept IPv4 too", "dim"
		}
		return "not listening", "dim"
	}
	return combinedVerdict(listeners)
}

func (g portGroup) column(value func(listener) string) []string {
	var values []string
	for _, l := range g.listeners {
		values = append(values, value(l))
	}
	return unique(values)
}

func reasons(listeners []listener) []string {
	var values []string
	for _, l := range listeners {
		values = append(values, l.Reason)
	}
	return values
}

func unique(values []string) []string {
	var out []string
	for _, v := range values {
		if v != "" && !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	return out
}

func (u *ui) portRows() []row {
	var rows []row
	for _, g := range groupPorts(u.view.Ports.Listeners) {
		word, palette := combinedVerdict(g.listeners)
		count := ""
		switch {
		case g.port.Protocol != "tcp":
		case u.view.ConnError != "":
			count = "?"
		default:
			count = fmt.Sprint(established(u.view.Connections, g.port))
		}
		rows = append(rows, row{ID: "port-group", Key: g.port.String(), Cells: []cell{
			{text: g.port.String(), width: 9, right: true},
			{text: strings.Join(g.column(func(l listener) string { return l.Addr.String() }), ", "), width: 20},
			{text: word, width: 11, palette: palette}, {text: count, width: 4, right: true},
			{text: strings.Join(g.column(func(l listener) string { return l.Owner }), ", ")}}})
	}
	if len(rows) == 0 {
		rows = append(rows, row{Text: "No listening ports found", Info: true})
	}
	info := func(label, value string) row {
		return row{Info: true, Palette: "dim", Cells: []cell{{text: label, width: 9, right: true}, {text: value}}}
	}
	if u.view.Ports.Docker != "" {
		rows = append(rows, info("Docker", u.view.Ports.Docker))
	}
	for _, network := range u.view.Ports.Networks {
		rows = append(rows, info("network", network))
	}
	if u.view.Ports.Error != "" {
		rows = append(rows, row{Text: u.view.Ports.Error, Palette: "warn", Info: true})
	}
	return rows
}

func (u *ui) historyRows() []row {
	var rows []row
	for _, h := range u.view.History {
		rows = append(rows, row{ID: "history", Key: h.ID, Cells: []cell{
			{text: h.Time.Local().Format("2006-01-02 15:04:05"), width: 19},
			{text: h.Status, width: 11, palette: historyPalette(h.Status)},
			{text: terminalText(h.User), width: 10}, {text: terminalText(h.Summary)}}})
	}
	if len(rows) == 0 {
		rows = append(rows, row{Text: "History starts with the original configuration before the first apply.", Info: true})
	}
	return rows
}

func historyPalette(status string) string {
	switch status {
	case "confirmed":
		return "allow"
	case "rolled back":
		return "warn"
	case "failed":
		return "block"
	case "pending":
		return "accent"
	}
	return "dim"
}

// Levels

func (u *ui) levelScreen(l level) screen {
	if l.kind == "pve-scope" {
		return u.proxmoxScopeScreen(l.index, false)
	}
	if l.kind == "pve-config" {
		return u.proxmoxScopeScreen(l.index, true)
	}
	keysDetail := "↑ ↓ Scroll · Esc Back · Shift ← → Switch tab · r refresh · q quit"
	keysActions := "↑ ↓ Move · Enter Select · Esc Back · Shift ← → Switch tab · r refresh · q quit"
	if u.view.Pending != nil {
		keysDetail = strings.Replace(keysDetail, "r refresh", "c confirm · r refresh", 1)
		keysActions = strings.Replace(keysActions, "r refresh", "c confirm · r refresh", 1)
	}
	label := func(text string) cell { return cell{text: text, width: 12, palette: "dim"} }
	switch l.kind {
	case "docker-container":
		return u.dockerContainerScreen(l.key, keysActions)
	case "docker-network":
		return u.dockerNetworkScreen(l.key, keysDetail)
	case "docker-port":
		return u.dockerPortScreen(l.key, keysActions)
	case "relay-port":
		return u.relayPortScreen(l.key, keysActions)
	case "fail2ban-setup":
		return u.fail2banSetupScreen(keysActions)
	case "fail2ban-jail":
		return u.fail2banJailScreen(l.key, keysActions)
	case "fail2ban-ban":
		return u.fail2banBanScreen(l.key, keysActions)
	case "port":
		g, ok := u.portGroup(l.key)
		if !ok {
			return screen{rows: []row{{Text: "This port is no longer listening.", Info: true}}, keys: keysDetail}
		}
		word, palette := combinedVerdict(g.listeners)
		info := func(name, value, palette string) row {
			return row{Info: true, Cells: []cell{label(name), {text: value, palette: palette}}}
		}
		rows := []row{
			info("Process", strings.Join(g.column(func(l listener) string { return l.Owner }), ", "), ""),
			info("Address", strings.Join(g.column(func(l listener) string { return l.Addr.String() }), ", "), ""),
			info("Verdict", word, palette),
		}
		for i, reason := range unique(reasons(g.listeners)) {
			name := ""
			if i == 0 {
				name = "Why"
			}
			rows = append(rows, info(name, reason, ""))
		}
		v4, p4 := g.family("ip")
		v6, p6 := g.family("ip6")
		l0 := g.listeners[0]
		rows = append(rows, row{Info: true}, info("IPv4", v4, p4), info("IPv6", v6, p6), row{Info: true},
			row{Info: true, Cells: []cell{label("Allowed"), {text: fmt.Sprint(l0.Accepted), width: 12, right: true}, {text: "packets since last reload", palette: "dim"}}},
			row{Info: true, Cells: []cell{label("Dropped"), {text: fmt.Sprint(l0.Dropped), width: 12, right: true}, {text: "packets since last reload", palette: "dim"}}})
		if len(g.listeners) > 1 {
			rows = append(rows, row{Info: true})
			for i, x := range g.listeners {
				name := ""
				if i == 0 {
					name = "Listeners"
				}
				w, p := verdict(x.Access)
				rows = append(rows, row{Info: true, Cells: []cell{label(name), {text: x.Addr.String(), width: 22},
					{text: w, width: 11, palette: p}, {text: x.Owner}}})
			}
		}
		rows = append(append(rows, row{Info: true}), u.connectionRows(g.port)...)
		if slices.ContainsFunc(g.listeners, func(l listener) bool { return l.Published }) {
			rows = append(rows, row{Info: true, Palette: "dim", Text: "Docker forwards published traffic to the container; those connections are not counted here."})
		}
		return screen{rows: rows, keys: keysDetail, notes: []string{"Host firewall view. Upstream reachability is unknown."}}
	case "nic":
		var nic *nicView
		for i := range u.view.Networks {
			if u.view.Networks[i].Name == l.key {
				nic = &u.view.Networks[i]
			}
		}
		label := func(text string) cell { return cell{text: text, width: 10, palette: "dim"} }
		if nic == nil {
			return screen{rows: []row{{Text: "This card is no longer present.", Info: true}}, keys: keysDetail}
		}
		rows := []row{{Info: true, Cells: []cell{label("State"), {text: nic.State, palette: statePalette(nic.State)}}}}
		for i, address := range nic.Addresses {
			name := ""
			if i == 0 {
				name = "Addresses"
			}
			rows = append(rows, row{Info: true, Cells: []cell{label(name), {text: address, width: 28}, {text: addressScope(address), palette: "dim"}}})
		}
		if len(nic.Addresses) == 0 {
			rows = append(rows, row{Info: true, Cells: []cell{label("Addresses"), {text: "none"}}})
		}
		rows = append(rows, row{Info: true})
		for i, family := range []string{"IPv4", "IPv6"} {
			name := ""
			if i == 0 {
				name = "Route"
			}
			found := false
			for _, route := range nic.Routes {
				if strings.HasPrefix(route, family+" ") {
					rows = append(rows, row{Info: true, Cells: []cell{label(name), {text: route}}})
					name, found = "", true
				}
			}
			if !found {
				rows = append(rows, row{Info: true, Cells: []cell{label(name), {text: family + " · no default route", palette: "dim"}}})
			}
		}
		rows = append(rows, row{Info: true}, row{Info: true, Cells: []cell{label("NAT"), {text: u.natRole(nic.Name)}}})
		var notes []string
		if u.view.NetError != "" {
			notes = append(notes, u.view.NetError)
		}
		return screen{rows: rows, keys: keysDetail, notes: notes}
	case "nat":
		value := func(name string, focused bool) string {
			if name == "" {
				name = "choose"
			}
			if focused && l.sel <= 0 {
				return color("selected", "‹"+name+"›")
			}
			return color("text", " "+name+" ")
		}
		pair := color("text", "from ") + value(u.nat.LAN, l.focus == 0) + color("text", "  →  to ") + value(u.nat.WAN, l.focus == 1)
		rows := []row{
			{ID: "nat-pair", Cells: []cell{{text: "NAT", width: 12}, {text: pair, palette: "raw"}}},
			{Info: true},
			{Info: true, Palette: "dim", Text: "Traffic from the inside card leaves through the outside card with its address."},
		}
		if u.draft.NAT != (natPair{}) {
			rows = append(rows, row{Info: true}, row{ID: "nat-off", Text: "Turn NAT off"})
		}
		return screen{rows: rows, keys: "↑ ↓ Move · ← → From or to · Enter Choose · Esc Back"}
	case "nat-pick":
		other, current := u.nat.LAN, u.nat.WAN
		if l.key == "lan" {
			other, current = u.nat.WAN, u.nat.LAN
		}
		var rows []row
		for _, nic := range u.natCards(other) {
			rows = append(rows, row{ID: "nat-card", Key: nic.Name, Cells: []cell{{text: terminalText(nic.Name), width: 12},
				{text: nic.State, width: 9, palette: statePalette(nic.State)}, {text: addressSummary(nic.Addresses)}}})
		}
		if l.sel < 0 {
			for i, r := range rows {
				if r.Key == current {
					u.top().sel = i
				}
			}
		}
		title := "Inside card: traffic from this network is translated"
		if l.key == "wan" {
			title = "Outside card: translated traffic leaves here"
		}
		return screen{title: title, rows: rows, keys: "↑ ↓ Move · Enter Choose · Esc Back"}
	case "ssh":
		rows, ok := u.sshDetail[l.key]
		if !ok {
			rows = []row{{Text: "Reading sshd settings…", Info: true}}
		}
		rows = append(slices.Clone(rows), u.sshActions(l.key)...)
		return screen{header: []cell{{text: "OPTION", width: 30}, {text: "EFFECTIVE VALUE AND THE FILE THAT SETS IT"}},
			rows: rows, keys: keysActions}
	case "history":
		return u.historyScreen(l.key, keysActions)
	case "history-diff":
		d := u.history[l.key]
		title := "Diff to the version before"
		for _, h := range u.view.History {
			if h.ID == l.key && h.Status == "rollback stopped" {
				title = "Expected and observed Proxmox configuration"
				break
			}
		}
		return screen{title: title, rows: diffRows(d.diff), sel: -2, keys: "↑ ↓ Scroll · Esc Back"}
	case "open-port", "forward-item":
		return u.itemScreen(l)
	case "edit":
		labels := map[string]string{
			"ssh-port": "SSH port", "ssh-source": "SSH source (blank for any source)",
			"port": "Open port (443 or 443/udp)", "forward": "Forward (8443/tcp 192.0.2.10:443 Web server)",
			"sshd-port": "New SSH port", "duo-integration": "Duo integration key",
			"duo-secret": "Duo secret key", "duo-host": "Duo API hostname",
			"pve-port": u.field.Key + " · Open port (443 or 443/udp)",
		}
		input := string(u.buffer[:u.cursor]) + "▏" + string(u.buffer[u.cursor:])
		if u.field.ID == "duo-secret" {
			input = strings.Repeat("•", u.cursor) + "▏" + strings.Repeat("•", len(u.buffer)-u.cursor)
		}
		return screen{title: labels[u.field.ID], rows: []row{{Text: input, Palette: "selected", Info: true}},
			keys: "← → Cursor · Enter Save · Esc Back"}
	case "preview":
		var rows []row
		if u.preview.RelayWarning != "" {
			rows = append(rows, row{Text: u.preview.RelayWarning, Palette: "warn", Info: true})
		}
		for _, change := range u.preview.Changes {
			rows = append(rows, row{Text: change, Info: true})
		}
		rows = append(rows, row{Info: true}, row{ID: "apply-now", Text: "Apply"}, row{ID: "show-diff", Text: "Show the diff"})
		return screen{title: u.preview.Summary, rows: rows, keys: "↑ ↓ Move · Enter Select · a apply · d diff · Esc Back"}
	case "diff":
		return screen{title: "Configuration diff", rows: diffRows(u.preview.diff()), sel: -2, keys: "↑ ↓ Scroll · Esc Back"}
	case "confirm":
		p := u.view.Pending
		switch {
		case p == nil:
			return screen{rows: []row{{Text: "Apply finished", Info: true}}, keys: "Esc Back"}
		case u.sshErr != nil:
			return screen{rows: []row{{Text: sshSessionText(u.login, u.sshErr), Info: true}}, keys: "Esc Back"}
		case !canConfirm(p, u.login.ssh) || !p.provenDuo(u.login.ssh):
			return screen{rows: []row{{Text: "To keep the change, " + p.confirmInstruction() + ".", Info: true}}, keys: "Esc Back"}
		}
		return screen{rows: []row{{Text: "Keep the active rules and save them for boot.", Info: true}, {Info: true},
			{ID: "confirm-now", Text: "Confirm"}}, keys: "Enter Confirm · Esc Back"}
	case "lock":
		return screen{rows: []row{
			{Text: "Block inbound host connections until nwall init or reboot.", Info: true},
			{Text: "Established connections to SSH listening ports stay open.", Info: true},
			{Info: true}, {ID: "lock-now", Text: "Lock now"}}, keys: "Enter Lock · Esc Back"}
	}
	var rows []row
	for _, line := range []string{
		"nwall opens on Status; Enter on a Status line opens its tab.",
		"Every tab is a list. ↑ ↓ move, Enter or → opens the line, Esc or ← goes back one level.",
		"← in a list goes up to the tab bar, where ← → change the tab and ↓ or Enter go back into the list.",
		"Shift ← → or Tab and Shift+Tab switch tabs from anywhere.",
		"Enter changes or toggles the line. → only opens; Esc never changes anything.",
		"Shortcuts: Space toggles switches and port forwards, or removes an open port.",
		"fail2ban: Space toggles a jail. u unbans the selected address immediately.",
		"v opens the change preview from any tab and level; a applies it from there.",
		"o open port · l lock · c confirm · r refresh · ? keys · q quit",
	} {
		rows = append(rows, row{Text: line, Info: true})
	}
	return screen{rows: rows, sel: -2, keys: "Esc Back"}
}

func (u *ui) natRole(name string) string {
	live := u.live()
	if live == nil || live.NAT == (natPair{}) {
		return "not used"
	}
	nat := live.NAT
	pair := nat.LAN + " → " + nat.WAN
	switch name {
	case nat.LAN:
		return "inside card of " + pair
	case nat.WAN:
		return "outside card of " + pair
	}
	return "not used · NAT runs " + pair
}

func (u *ui) itemScreen(l level) screen {
	keys := "↑ ↓ Move · Enter Select · Esc Back"
	if l.kind == "open-port" && l.index < len(u.draft.Ports) {
		value := u.draft.Ports[l.index].String()
		return screen{title: "Open port " + value, rows: []row{
			{ID: "port-edit", Index: l.index, Text: "Change " + value + "…"},
			{ID: "port-remove", Index: l.index, Text: "Remove " + value}}, keys: keys}
	}
	if l.kind == "forward-item" && l.index < len(u.draft.Forwards) {
		f := u.draft.Forwards[l.index]
		return screen{title: f.description(), rows: []row{
			{ID: "forward-edit", Index: l.index, Text: "Change this forward…"},
			{ID: "forward-remove", Index: l.index, Text: "Remove this forward"}}, keys: keys}
	}
	return screen{rows: []row{{Text: "This entry is no longer in the list.", Info: true}}, keys: "Esc Back"}
}

func (u *ui) historyScreen(id string, keys string) screen {
	var entry *historyEntry
	for i := range u.view.History {
		if u.view.History[i].ID == id {
			entry = &u.view.History[i]
		}
	}
	if entry == nil {
		return screen{rows: []row{{Text: "This version is no longer in History.", Info: true}}, keys: "Esc Back"}
	}
	label := func(text string) cell { return cell{text: text, width: 12, palette: "dim"} }
	rows := []row{
		{Info: true, Cells: []cell{label("Time"), {text: entry.Time.Local().Format("2006-01-02 15:04:05")}}},
		{Info: true, Cells: []cell{label("Status"), {text: entry.Status, palette: historyPalette(entry.Status)}}},
		{Info: true, Cells: []cell{label("User"), {text: terminalText(entry.User)}}},
		{Info: true, Cells: []cell{label("Summary"), {text: terminalText(entry.Summary)}}},
		{Info: true},
	}
	d, ok := u.history[id]
	switch {
	case !ok:
		rows = append(rows, row{Info: true, Cells: []cell{label("Changes"), {text: "Reading…"}}})
	case d.err != "":
		rows = append(rows, row{Info: true, Cells: []cell{label("Changes"), {text: d.err, palette: "warn"}}})
	default:
		for i, change := range d.changes {
			name := ""
			if i == 0 {
				name = "Changes"
			}
			rows = append(rows, row{Info: true, Cells: []cell{label(name), {text: terminalText(change)}}})
		}
	}
	rows = append(rows, row{Info: true})
	if ok && d.diff != "" {
		title := "Show the diff"
		if entry.Status == "rollback stopped" {
			title = "Show expected and observed configurations"
		}
		rows = append(rows, row{ID: "history-diff", Key: id, Text: title})
	}
	if u.platform.PVEVersion == "" && !entry.PVE {
		rows = append(rows, row{ID: "restore", Key: id, Text: "Restore this version…"})
	}
	return screen{rows: rows, keys: keys}
}

func diffRows(diff string) []row {
	var rows []row
	for _, line := range strings.Split(strings.TrimSuffix(diff, "\n"), "\n") {
		palette := "text"
		switch {
		case strings.HasPrefix(line, "+++"), strings.HasPrefix(line, "---"):
			palette = "dim"
		case strings.HasPrefix(line, "+"):
			palette = "allow"
		case strings.HasPrefix(line, "-"):
			palette = "block"
		case strings.HasPrefix(line, "@@"):
			palette = "accent"
		}
		rows = append(rows, row{Text: terminalText(strings.ReplaceAll(line, "\t", "    ")), Palette: palette, Info: true, NoWrap: true})
	}
	return rows
}

func (u *ui) live() *firewall {
	return u.view.liveFirewall()
}

// trying is true while an apply that changes the firewall waits for
// confirmation. Edits are blocked then, so the draft has no changes of its own.
func (u *ui) trying() bool {
	p := u.view.Pending
	return p != nil && !p.KeepFirewall
}

// draftChanges counts the change lines the apply preview would list for
// the draft: the firewall changes and the IPv6 switch. The preview's fixed
// notes, such as the 60-second rollback, are not changes and do not count.
func (u *ui) draftChanges() int {
	if !u.loaded || u.view.Pending != nil {
		return 0
	}
	n := len(u.pveEdits)
	if u.platform.PVEVersion == "" {
		n += len(firewallChanges(u.live(), &u.draft))
	}
	if u.ipv6 != nil {
		n++
	}
	n += len(u.fail2ban.Jails)
	if u.fail2ban.Setup {
		n++
	}
	return n
}

// without removes one entry. Removing the last one leaves the list as it was
// loaded, so undoing an edit leaves no difference to the live settings.
func without[T any](list []T, i int) []T {
	list = slices.Delete(list, i, i+1)
	if len(list) == 0 {
		return nil
	}
	return list
}

// Path and frame

func (u *ui) path() string {
	parts := []string{tabs[u.tab]}
	for _, l := range u.levels {
		name := ""
		switch l.kind {
		case "pve-scope":
			name = "Scope"
			if l.index < len(u.view.Proxmox.Firewall) {
				name = u.view.Proxmox.Firewall[l.index].Name
			}
		case "port", "nic", "fail2ban-jail", "fail2ban-ban":
			name = l.key
		case "ssh":
			name = sshSettingNames[l.key]
		case "fail2ban-setup":
			name = "Setup"
		case "docker-container":
			if c := u.dockerContainer(l.key); c != nil {
				name = c.name()
			}
		case "docker-network":
			if n := u.dockerNetwork(l.key); n != nil {
				name = terminalText(n.Name)
			}
		case "docker-port":
			name = l.key
			if _, value, ok := strings.Cut(l.key, " "); ok {
				name = value
			}
		case "relay-port":
			if r := u.draftRelay(l.key); r != nil {
				name = r.name()
			}
		case "open-port":
			name = "open port"
			if l.index < len(u.draft.Ports) {
				name = u.draft.Ports[l.index].String()
			}
		case "forward-item":
			name = "forward"
			if l.index < len(u.draft.Forwards) {
				name = terminalText(u.draft.Forwards[l.index].name())
			}
		case "history":
			name = l.key
			for _, h := range u.view.History {
				if h.ID == l.key && l.key != "original" {
					name = h.Time.Local().Format("2006-01-02 15:04")
				}
			}
		case "nat":
			name = "NAT"
		case "nat-pick":
			name = "inside card"
			if l.key == "wan" {
				name = "outside card"
			}
		case "edit":
			name = "Edit"
		case "history-diff", "diff":
			name = "Diff"
		case "help":
			name = "Keys"
		default:
			name = strings.ToUpper(l.kind[:1]) + l.kind[1:]
		}
		parts = append(parts, name)
	}
	return strings.Join(parts, " › ")
}

func (u *ui) View() tea.View {
	s := u.screen()
	host := u.view.Host
	if host == "" {
		host = "nwall"
	}
	// The right side shows, most important first: unapplied changes, a
	// pending apply or lock, then the session. The session gives way first.
	var right []string
	if n := u.draftChanges(); n > 0 {
		word := "changes"
		if n == 1 {
			word = "change"
		}
		right = append(right, color("changes", fmt.Sprintf("%d %s", n, word)))
	}
	if u.view.Pending != nil {
		right = append(right, color("warn", fmt.Sprintf("Apply pending · %d s left", remaining(u.view.Pending))))
	} else if u.view.Locked {
		right = append(right, color("block", "Locked until nwall init or reboot"))
	}
	session := color("dim", sshSessionText(u.login, u.sshErr))
	left := color("accent", host) + color("dim", "  ·  ") + color("text", u.path())
	status := strings.Join(append(slices.Clone(right), session), color("dim", "  ·  "))
	if ansi.StringWidth(left)+ansi.StringWidth(status)+3 > u.width {
		status = strings.Join(right, color("dim", "  ·  "))
	}
	if ansi.StringWidth(left)+ansi.StringWidth(status)+3 > u.width {
		left = ansi.Truncate(left, max(1, u.width-ansi.StringWidth(status)-3), "…")
	}
	gap := max(2, u.width-ansi.StringWidth(left)-ansi.StringWidth(status)-1)
	topBar := left + strings.Repeat(" ", gap) + status
	tabLine := ""
	for i, name := range tabs {
		if u.platform.PVEVersion != "" && !slices.Contains(pveTabs, i) {
			continue
		}
		switch {
		case i == u.tab && u.tabFocus:
			tabLine += color("selected", "›"+name+"‹")
		case i == u.tab:
			tabLine += color("selected", " "+name+" ")
		default:
			tabLine += color("dim", " "+name+" ")
		}
	}
	third := ""
	if s.title != "" {
		third = color("accent", s.title)
	} else if s.header != nil {
		third = u.renderRow(row{Cells: s.header, Palette: "dim"}, false)
	}
	header := []string{topBar, tabLine, third}
	var detail []string
	add := func(palette, text string) {
		for _, line := range wrapText(text, u.width) {
			detail = append(detail, color(palette, line))
		}
	}
	for _, note := range s.notes {
		add("dim", note)
	}
	if u.busy {
		add("dim", "Working…")
	} else if u.err != "" {
		for _, line := range strings.Split(u.err, "\n") {
			add("warn", line)
		}
	} else if u.notice != "" {
		add("dim", u.notice)
	}
	keys := s.keys
	if k := u.kind(); u.draftChanges() > 0 && k != "edit" && k != "preview" && k != "diff" {
		keys = "v changes · " + keys
	}
	footer := wrapKeys(keys, max(9, u.width-2))
	room := max(1, u.height-len(header)-len(detail)-len(footer)-1)
	scrollFrom := 0
	if s.sel >= 0 {
		scrollFrom = s.sel - room/2
	} else {
		scrollFrom = s.scroll
		if l := u.top(); l != nil {
			l.scroll = max(0, min(l.scroll, len(s.rows)-room))
		}
	}
	scrollFrom = max(0, min(scrollFrom, len(s.rows)-room))
	output := header
	for i := scrollFrom; i < min(len(s.rows), scrollFrom+room); i++ {
		output = append(output, u.renderRow(s.rows[i], i == s.sel && !s.rows[i].Info))
	}
	for len(output) < u.height-len(detail)-len(footer)-1 {
		output = append(output, "")
	}
	output = append(output, detail...)
	for _, line := range footer {
		line = " " + line + " "
		output = append(output, color("bar", line+strings.Repeat(" ", max(0, u.width-ansi.StringWidth(line)))))
	}
	for i, line := range output {
		output[i] = ansi.Truncate(line, max(1, u.width), "…")
	}
	view := tea.NewView(strings.Join(output, "\n"))
	view.AltScreen = true
	return view
}

// renderRow lays the cells out in fixed columns. A selected row keeps the
// colour of its verdict cells, so the word and the colour stay together.
func (u *ui) renderRow(r row, selected bool) string {
	if len(r.Cells) == 0 {
		palette := r.Palette
		if palette == "" {
			palette = "text"
		}
		if r.Info && r.Text == "" {
			return ""
		}
		return highlighted(r.Text, selected, palette)
	}
	marker := "  "
	if selected {
		marker = color("selected", "› ")
	}
	used, parts := 2, []string{}
	for i, c := range r.Cells {
		width := c.width
		last := i == len(r.Cells)-1
		if width == 0 || last && width > u.width-used {
			width = max(1, u.width-used)
		}
		text := fit(c.text, width, c.right, last)
		palette := c.palette
		if palette == "" {
			palette = r.Palette
		}
		if palette == "" {
			palette = "text"
		}
		if selected && palette == "text" {
			palette = "selected"
		}
		if palette != "raw" {
			text = color(palette, text)
		}
		parts = append(parts, text)
		used += width + 2
	}
	return marker + strings.Join(parts, "  ")
}

// fit truncates with … and pads to a fixed width, so a longer value never
// shifts the next column.
func fit(text string, width int, right, last bool) string {
	text = ansi.Truncate(text, width, "…")
	pad := width - ansi.StringWidth(text)
	switch {
	case pad <= 0, last && !right:
		return text
	case right:
		return strings.Repeat(" ", pad) + text
	}
	return text + strings.Repeat(" ", pad)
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

// NeoSolarized, with a 256-colour fallback. Only the key bar sets a
// background; everything else keeps the terminal's own.
func color(name, value string) string {
	type style struct {
		rgb, fallback    string
		background, bold bool
	}
	colors := map[string]style{
		"text": {"131;148;150", "244", false, false}, "dim": {"88;110;117", "240", false, false},
		"accent": {"38;139;210", "33", false, false}, "selected": {"42;161;152", "37", false, false},
		"allow": {"133;153;0", "64", false, false}, "local": {"42;161;152", "37", false, false},
		"block": {"220;50;47", "160", false, false}, "warn": {"203;75;22", "166", false, false},
		"bar": {"7;54;66", "235", true, false}, "changes": {"181;137;0", "136", false, true},
	}
	c := colors[name]
	prefix := "38"
	if c.background {
		prefix = "48"
	}
	if c.bold {
		prefix = "1;" + prefix
	}
	profile := os.Getenv("COLORTERM")
	if os.Getenv("TMUX") == "" && (profile == "truecolor" || profile == "24bit") {
		return "\x1b[" + prefix + ";2;" + c.rgb + "m" + value + "\x1b[0m"
	}
	return "\x1b[" + prefix + ";5;" + c.fallback + "m" + value + "\x1b[0m"
}
