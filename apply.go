package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"reflect"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const (
	runPath        = "/run/nwall"
	pendingPath    = runPath + "/pending.json"
	rollbackBinary = statePath + "/rollback"
	versionTime    = "20060102T150405.000000000Z"
	applyWindow    = time.Minute
)

type plan struct {
	Before, After         files
	BootBefore, BootAfter bool
	Firewall              *firewall
	IPv6                  *bool
	Restore               *historyEntry
	Summary               string
	RequiresSSH           bool
	Changes               []string
}

type pending struct {
	ID                    string
	Deadline              int64
	ReadyTicks            uint64
	RequiresSSH           bool
	Committed             bool
	WritingDisk           bool
	BootBefore, BootAfter bool
	BootChanged           bool
	Before, After         files
	OldRules              []byte
	OldTuning             tuning
	Session               *sshSession
}

func locked(work func() error) error {
	if err := privateDir(runPath); err != nil {
		return err
	}
	fd, err := unix.Open(runPath+"/lock", unix.O_RDWR|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	if err := unix.Flock(fd, unix.LOCK_EX); err != nil {
		return err
	}
	return work()
}

func currentPending() (*pending, error) {
	var p pending
	err := loadJSON(pendingPath, &p)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return &p, err
}

func noPending() error {
	p, err := currentPending()
	if err != nil {
		return err
	}
	if p != nil {
		return errors.New("an apply is pending. Confirm it or wait for rollback")
	}
	return nil
}

func bootClock() (int64, error) {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts); err != nil {
		return 0, err
	}
	return ts.Nano(), nil
}

func newPlan(f *firewall, disable *bool, restore *historyEntry, summary string) (plan, error) {
	p := plan{Firewall: f, IPv6: disable, Restore: restore, Summary: summary}
	before, err := currentFiles()
	if err != nil {
		return p, err
	}
	p.Before, p.After = before, maps.Clone(before)
	p.BootBefore, err = bootEnabled()
	if err != nil {
		return p, err
	}
	p.BootAfter = true
	foreign, previous, _, err := splitConfig(before[configPath].Data)
	if err != nil {
		return p, err
	}
	previousForeign := foreign
	if restore != nil {
		if restore.BootEnabled != nil {
			p.BootAfter = *restore.BootEnabled
		}
		p.After = maps.Clone(restore.Files)
		foreign, p.Firewall, _, err = splitConfig(restore.Files[configPath].Data)
		if err != nil {
			return p, err
		}
		p.Changes = append(p.Changes, "Restore "+restore.ID+" · "+restore.Summary)
	}
	clean, err := sanitizeConfig(foreign, true)
	if err != nil {
		return p, err
	}
	if !bytes.Equal(clean, foreign) {
		p.Changes = append(p.Changes, "Remove the global flush from the active boot file")
	}
	block, err := managed(p.Firewall)
	if err != nil {
		return p, err
	}
	cfg := p.After[configPath]
	if !cfg.Present {
		cfg = savedFile{Present: true, Mode: 0644}
	}
	cfg.Data = activeConfig(clean, block)
	p.After[configPath] = cfg
	if restore == nil {
		if disable != nil {
			p.After[ipv6Path] = savedFile{}
			if *disable {
				p.After[ipv6Path] = savedFile{true, 0644, []byte(ipv6Disabled)}
			}
		}
		ipv4, ipv6 := forwarding(p.Firewall)
		p.After[forwardPath] = savedFile{}
		var lines string
		if ipv4 {
			lines += "net.ipv4.ip_forward = 1\n"
		}
		if ipv6 {
			lines += "net.ipv6.conf.all.forwarding = 1\n"
		}
		if lines != "" {
			p.After[forwardPath] = savedFile{true, 0644, []byte(lines)}
		}
	}
	p.RequiresSSH = sshChanged(previous, p.Firewall) || restore != nil && !bytes.Equal(previousForeign, foreign)
	p.Changes = append(p.Changes, firewallChanges(previous, p.Firewall)...)
	if p.BootBefore != p.BootAfter {
		p.Changes = append(p.Changes, "Debian's nftables.service at boot: "+onOff(p.BootAfter))
	}
	ipv6Change := disable
	if restore != nil {
		key := ipv6Conf + "default" + ipv6Disable
		if value, ok := restore.Tuning[key]; ok {
			current, err := os.ReadFile(sysctlRoot + key)
			if err == nil && strings.TrimSpace(string(current)) != value {
				disabled := value == "1"
				ipv6Change = &disabled
			}
		}
	}
	if ipv6Change != nil {
		if *ipv6Change {
			p.Changes = append(p.Changes, "Disable IPv6 in the kernel; keep it on for loopback")
			sockets, err := procSockets("tcp")
			if err != nil {
				return p, err
			}
			udp, err := procSockets("udp")
			if err != nil {
				return p, err
			}
			p.Changes = append(p.Changes, ipv6ListenerWarnings(append(sockets, udp...))...)
		} else {
			p.Changes = append(p.Changes, "Enable IPv6 in the kernel; global addresses return when networking runs again")
		}
	}
	if p.RequiresSSH {
		p.Changes = append(p.Changes, "Confirm from a new SSH login after applying")
	}
	p.Changes = append(p.Changes, "The system rolls back after 60 seconds without confirmation")
	return p, nil
}

func sshChanged(old, next *firewall) bool {
	switch {
	case old == nil:
		return next != nil && (next.Deny || next.SSH)
	case next == nil:
		return old.Deny || old.SSH
	default:
		return next.touchesSSH(*old)
	}
}

func firewallChanges(old, next *firewall) []string {
	if next == nil {
		return []string{"Remove nwall's active firewall rules"}
	}
	var lines []string
	if old == nil || old.Deny != next.Deny {
		verdict := "allow"
		if next.Deny {
			verdict = "deny"
		}
		lines = append(lines, "Default incoming policy: "+verdict)
	}
	if old == nil || old.SSH != next.SSH || old.SSHPort != next.SSHPort || old.SSHSource != next.SSHSource {
		line := "Disable the explicit SSH allowance"
		if next.SSH {
			line = fmt.Sprintf("Allow SSH on %d/tcp from %s", next.SSHPort, sourceName(next.SSHSource))
		}
		lines = append(lines, line)
	}
	if old == nil || old.Ping != next.Ping {
		line := "Disable the explicit ping allowance"
		if next.Ping {
			line = "Allow ping"
		}
		lines = append(lines, line)
	}
	if old == nil || !reflect.DeepEqual(old.Ports, next.Ports) {
		lines = append(lines, "Open ports: "+portsText(next.Ports))
	}
	if old == nil || !reflect.DeepEqual(old.Forwards, next.Forwards) {
		lines = append(lines, "Port forwards: "+forwardsText(next.Forwards))
	}
	if old == nil || old.NAT != next.NAT {
		line := "NAT off"
		if next.NAT != (natPair{}) {
			line = "NAT on: " + next.NAT.LAN + " → " + next.NAT.WAN
		}
		lines = append(lines, line)
	}
	return lines
}

func forwarding(f *firewall) (ipv4, ipv6 bool) {
	if f != nil {
		ipv4 = f.NAT != (natPair{})
		for _, x := range f.Forwards {
			ipv4 = ipv4 || x.Target.Addr().Is4()
			ipv6 = ipv6 || x.Target.Addr().Is6()
		}
	}
	return ipv4, ipv6
}

func proposedTuning(p plan, before tuning, original historyEntry, docker bool) (tuning, error) {
	next := maps.Clone(before)
	applyForward := func(previouslyOwned bool, enabled bool, originalValue string, change func(tuning, string)) {
		switch {
		case enabled:
			change(next, "1")
		case previouslyOwned && !docker:
			change(next, originalValue)
		}
	}
	if p.Restore != nil {
		for name := range next {
			if value, ok := p.Restore.Tuning[name]; ok {
				if docker && value == "0" && (name == ipForward || strings.HasSuffix(name, ipv6Forward)) {
					continue
				}
				next[name] = value
			}
		}
	} else {
		previous := string(p.Before[forwardPath].Data)
		ipv4, ipv6 := forwarding(p.Firewall)
		applyForward(strings.Contains(previous, "net.ipv4.ip_forward"), ipv4, original.Tuning[ipForward], setIPv4Forward)
		applyForward(strings.Contains(previous, "net.ipv6.conf.all.forwarding"), ipv6,
			original.Tuning[ipv6Conf+"all"+ipv6Forward], setIPv6Forward)
	}
	if p.IPv6 != nil {
		if _, ok := before[ipv6Conf+"all"+ipv6Disable]; !ok {
			return nil, errors.New("IPv6 sysctls are unavailable")
		}
		setIPv6(next, *p.IPv6)
	}
	return next, nil
}

func startApply(p plan, admin *sshSession) (*pending, error) {
	var out *pending
	err := locked(func() error {
		if err := noPending(); err != nil {
			return err
		}
		now, err := currentFiles()
		if err != nil {
			return err
		}
		if !reflect.DeepEqual(now, p.Before) {
			return errors.New("configuration changed since the preview. Refresh and try again")
		}
		if admin != nil && admin.Peer.Addr().Is6() && (p.IPv6 != nil && *p.IPv6 ||
			p.Restore != nil && p.Restore.Tuning[ipv6Conf+"all"+ipv6Disable] == "1") {
			return errors.New("use an IPv4 SSH login or the local console before disabling IPv6")
		}
		live, err := ownedLive(now[configPath].Data)
		if err != nil {
			return err
		}
		_, previous, _, _ := splitConfig(now[configPath].Data)
		if p.Firewall != nil && (previous == nil || previous.NAT != p.Firewall.NAT) {
			for _, name := range []string{p.Firewall.NAT.LAN, p.Firewall.NAT.WAN} {
				if name != "" && !interfaceExists(name) {
					return fmt.Errorf("interface %s is unavailable", name)
				}
			}
		}
		items, err := nftRules()
		if err != nil {
			return err
		}
		ipv4, ipv6 := forwarding(p.Firewall)
		if ipv4 || ipv6 {
			if err := checkForwardPath(items, p.Firewall.NAT, ipv6); err != nil {
				return err
			}
		}
		if _, err := run(p.After[configPath].Data, "nft", "--check", "-f", "-"); err != nil {
			return err
		}
		kernel, err := readTuning()
		if err != nil {
			return err
		}
		original, err := keepOriginal(now, kernel)
		if err != nil {
			return err
		}
		target, err := proposedTuning(p, kernel, original, dockerMode(items) != "")
		if err != nil {
			return err
		}
		oldTuning, newTuning := tuningChanges(kernel, target)
		enabled, err := bootEnabled()
		if err != nil {
			return err
		}
		if enabled != p.BootBefore {
			return errors.New("nftables.service enablement changed since the preview. Refresh and try again")
		}
		stamp := time.Now().UTC()
		state := &pending{ID: stamp.Format(versionTime), RequiresSSH: p.RequiresSSH ||
			p.Firewall != nil && p.Firewall.Deny && (len(live) == 0 || isLocked(live)),
			Before: now, After: p.After, OldRules: live, OldTuning: oldTuning, Session: admin,
			BootBefore: p.BootBefore, BootAfter: p.BootAfter}
		runtime := tableReset
		if p.Firewall != nil {
			runtime = p.Firewall.render(admin)
		}
		if err := writeHistory(historyEntry{ID: state.ID, Time: stamp, User: realUser(),
			Summary: p.Summary, Status: "pending", Files: p.After, BootEnabled: &p.BootAfter, Tuning: target}); err != nil {
			return err
		}
		if err := armRollback(state); err != nil {
			return errors.Join(err, updateHistory(state.ID, "failed"))
		}
		if _, err := run([]byte(runtime), "nft", "-f", "-"); err != nil {
			return errors.Join(err, rollbackLocked(state))
		}
		if err := writeTuning(newTuning); err != nil {
			return errors.Join(err, rollbackLocked(state))
		}
		state.ReadyTicks, err = uptimeTicks()
		if err == nil {
			err = saveJSON(pendingPath, state)
		}
		if err != nil {
			return errors.Join(err, rollbackLocked(state))
		}
		out = state
		return nil
	})
	return out, err
}

func bootEnabled() (bool, error) {
	if _, err := run(nil, "systemctl", "is-enabled", "--quiet", "nftables.service"); err == nil {
		return true, nil
	}
	if _, err := run(nil, "systemctl", "cat", "nftables.service"); err != nil {
		return false, fmt.Errorf("Debian's nftables.service is unavailable: %w", err)
	}
	return false, nil
}

func setBootEnabled(enabled bool) error {
	action := "disable"
	if enabled {
		action = "enable"
	}
	// With --now, disabling would run the distro unit's global ExecStop.
	_, err := run(nil, "systemctl", action, "nftables.service")
	return err
}

func armRollback(p *pending) error {
	binary, err := os.Open("/proc/self/exe")
	if err != nil {
		return err
	}
	defer binary.Close()
	data, err := io.ReadAll(binary)
	if err != nil {
		return err
	}
	if err := atomicFile(rollbackBinary, data, 0700); err != nil {
		return err
	}
	armed := false
	defer func() {
		if !armed {
			_ = os.Remove(rollbackBinary)
		}
	}()
	// Debian may mount /run noexec. Make systemd execute the staged helper
	// now, while the old firewall is still in place.
	if _, err := run(nil, "systemd-run", "--quiet", "--wait", "--collect", rollbackBinary, "--version"); err != nil {
		return fmt.Errorf("cannot start the rollback helper: %w", err)
	}
	clock, err := bootClock()
	if err != nil {
		return err
	}
	p.Deadline = clock + int64(applyWindow)
	if err := saveJSON(pendingPath, p); err != nil {
		return err
	}
	_, err = run(nil, "systemd-run", "--quiet", "--collect", "--unit="+rollbackUnit(p.ID),
		"--on-active=60s", "--timer-property=AccuracySec=1s", "--property=Restart=on-failure",
		"--property=RestartSec=5s", rollbackBinary, "__rollback", p.ID)
	if err != nil {
		return errors.Join(err, removePending())
	}
	armed = true
	return nil
}

func rollbackUnit(id string) string { return "nwall-rollback-" + id }

func removePending() error {
	if err := os.Remove(pendingPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	_ = os.Remove(rollbackBinary)
	return syncDir(runPath)
}

func cleanTimer(id string) {
	_, _ = run(nil, "systemctl", "stop", rollbackUnit(id)+".timer")
}

func confirmApply(admin *sshSession) error {
	return locked(func() error {
		p, err := currentPending()
		if err != nil || p == nil {
			if err == nil {
				err = errors.New("there is no pending apply")
			}
			return err
		}
		clock, err := bootClock()
		if err != nil {
			return err
		}
		if p.ReadyTicks == 0 || p.Committed || clock >= p.Deadline {
			return errors.New("this apply is no longer awaiting confirmation")
		}
		if !canConfirm(p, admin) {
			return errors.New("open a new SSH login and run sudo nwall confirm from that login")
		}
		current, err := currentFiles()
		if err != nil {
			return err
		}
		if !reflect.DeepEqual(current, p.Before) {
			return errors.New("configuration changed while this apply was pending")
		}
		enabled, err := bootEnabled()
		if err != nil {
			return err
		}
		if enabled != p.BootBefore {
			return errors.New("nftables.service enablement changed while this apply was pending")
		}
		p.WritingDisk = true
		p.BootChanged = p.BootBefore != p.BootAfter
		if err := saveJSON(pendingPath, p); err != nil {
			return err
		}
		fail := func(err error) error { return errors.Join(err, rollbackLocked(p)) }
		if err := p.After.writeChanges(p.Before); err != nil {
			return fail(err)
		}
		if p.BootChanged {
			if err := setBootEnabled(p.BootAfter); err != nil {
				return fail(err)
			}
		}
		if p.Session != nil {
			// Remove only the temporary rescue rule, preserving counters.
			if err := removeRescueRule(); err != nil {
				return fail(err)
			}
		}
		p.Committed = true
		if err := saveJSON(pendingPath, p); err != nil {
			p.Committed = false
			return fail(err)
		}
		if err := updateHistory(p.ID, "confirmed"); err != nil {
			return err // The timer retries finalizing an already committed apply.
		}
		if err := removePending(); err != nil {
			return err
		}
		cleanTimer(p.ID)
		return nil
	})
}

func canConfirm(p *pending, admin *sshSession) bool {
	return !p.RequiresSSH || admin != nil && p.ReadyTicks != 0 && admin.Started > p.ReadyTicks &&
		(p.Session == nil || !p.Session.same(*admin))
}

func rollback(id string) error {
	return locked(func() error {
		p, err := currentPending()
		if err != nil || p == nil {
			return err
		}
		if p.ID != id {
			return nil
		}
		return rollbackLocked(p)
	})
}

func rollbackLocked(p *pending) error {
	if p.Committed {
		if err := updateHistory(p.ID, "confirmed"); err != nil {
			return err
		}
		return removePending()
	}
	err := errors.Join(nftReplace(p.OldRules), writeTuning(p.OldTuning))
	if p.WritingDisk {
		err = errors.Join(err, p.Before.writeChanges(p.After))
	}
	if p.BootChanged {
		err = errors.Join(err, setBootEnabled(p.BootBefore))
	}
	if err != nil {
		return err // Leave the rollback service enough state to retry.
	}
	if err := updateHistory(p.ID, "rolled back"); err != nil {
		return err
	}
	return removePending()
}

func ownedLive(config []byte) ([]byte, error) {
	_, _, owned, err := splitConfig(config)
	if err != nil {
		return nil, err
	}
	live, err := nftLiveTable()
	if err != nil {
		return nil, err
	}
	if len(live) != 0 && !owned && !isLocked(live) {
		return nil, errors.New("the running inet nwall table is not owned by nwall")
	}
	return live, nil
}

func isLocked(live []byte) bool {
	return bytes.Contains(live, []byte("comment \"nwall temporary lock\""))
}
