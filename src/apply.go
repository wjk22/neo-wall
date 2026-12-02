package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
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
	Changes               []string
	RelayWarning          string
	SSH                   *sshChange
	Fail2ban              *fail2banChange
	KeepFirewall          bool
	PVEHost               bool
	PVE                   *pvePlan
}

type pending struct {
	ID                    string
	BootID                string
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
	SSH                   *sshChange
	SSHWriting            bool
	Fail2ban              *fail2banChange
	Fail2banWriting       bool
	Fail2banLoading       bool
	KeepFirewall          bool
	FinalRules            []byte
	PVEHost               bool
	PVE                   *pveTrial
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
	for _, path := range []string{pvePendingPath, sshPendingPath, pendingPath} {
		err := loadJSON(path, &p)
		if !errors.Is(err, os.ErrNotExist) {
			return &p, err
		}
	}
	return nil, nil
}

func (p *pending) path() string {
	if p.PVE != nil {
		return pvePendingPath
	}
	if p.SSH != nil || p.Fail2ban != nil {
		return sshPendingPath
	}
	return pendingPath
}

func (p *pending) save() error { return saveJSON(p.path(), p) }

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

func newServicePlan(summary string) (plan, error) {
	return newServicePlanForHost(summary, false)
}

func newServicePlanForHost(summary string, pve bool) (plan, error) {
	p := plan{Summary: summary, KeepFirewall: true, PVEHost: pve}
	var err error
	if p.Before, err = currentFiles(); err != nil {
		return p, err
	}
	if !pve {
		if p.BootBefore, err = bootEnabled(); err != nil {
			return p, err
		}
	}
	p.After, p.BootAfter = maps.Clone(p.Before), p.BootBefore
	p.Changes = []string{"The system rolls back after 60 seconds without confirmation"}
	return p, nil
}

func newPlan(f *firewall, disable *bool, restore *historyEntry, summary string, login loginSession, relay relayView) (plan, error) {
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
	if restore != nil {
		if restore.BootEnabled != nil {
			p.BootAfter = *restore.BootEnabled
		}
		p.After = maps.Clone(restore.Files)
		for _, path := range []string{pveFilter, pbsFilter} {
			if _, known := p.After[path]; !known {
				p.After[path] = before[path]
			}
		}
		p.Changes = append(p.Changes, "Restore "+restore.ID+" · "+restore.Summary)
	}
	cfg, err := planBootFile(before[configPath], f, restore)
	if err != nil {
		return p, err
	}
	if cfg.removedFlush {
		p.Changes = append(p.Changes, "Remove the global flush from the active boot file")
	}
	p.After[configPath], p.Firewall = cfg.file, cfg.next
	p.RelayWarning = relay.warning(p.Firewall)
	if disable != nil {
		p.After[ipv6Path] = savedFile{}
		if *disable {
			p.After[ipv6Path] = savedFile{true, 0644, []byte(ipv6Disabled)}
		}
	}
	if restore != nil && restore.ID == "original" {
		p.After[forwardPath] = withoutIPv6Forwarding(p.After[forwardPath])
	} else {
		p.After[forwardPath] = savedFile{}
		if p.Firewall != nil && p.Firewall.natEnabled() {
			p.After[forwardPath] = savedFile{true, 0644, []byte("net.ipv4.ip_forward = 1\n")}
		}
	}
	needsSSH := false
	if login.remote {
		ports, err := protectingSSHPorts(login.ssh)
		if err != nil {
			return p, err
		}
		needsSSH = login.requiresSSH(cfg.previous, p.Firewall, ports, false)
	}
	p.Changes = append(p.Changes, firewallChanges(cfg.previous, p.Firewall)...)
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
			if err := checkIPv6Off(); err != nil {
				return p, err
			}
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
	if needsSSH {
		p.Changes = append(p.Changes, "Confirm from a new SSH login after applying")
	}
	p.Changes = append(p.Changes, "The system rolls back after 60 seconds without confirmation")
	if restore != nil {
		change, err := planSSHRestore(restore)
		if err != nil {
			return p, err
		}
		p.attachSSH(change, login)
		if err := p.setFail2ban(fail2banRequest{}, login); err != nil {
			return p, err
		}
	}
	return p, nil
}

type plannedBootFile struct {
	file           savedFile
	previous, next *firewall
	removedFlush   bool
}

func planBootFile(current savedFile, next *firewall, restore *historyEntry) (plannedBootFile, error) {
	foreign, previous, _, err := splitConfig(current.Data)
	result := plannedBootFile{file: current, previous: previous, next: next}
	if err != nil {
		return result, err
	}
	if restore != nil {
		result.file = restore.Files[configPath]
		if restore.ID == "original" {
			result.next = nil
			return result, nil
		}
		archivedForeign, archived, owned, err := splitConfig(result.file.Data)
		if err != nil {
			return result, err
		}
		if !bytes.Equal(foreign, archivedForeign) {
			return result, errors.New("cannot restore this version because the non-nwall part of /etc/nftables.conf differs from the current file")
		}
		result.next = archived
		if !owned {
			return result, nil
		}
	} else {
		clean, err := sanitizeConfig(foreign, true)
		if err != nil {
			return result, err
		}
		result.removedFlush = !bytes.Equal(clean, foreign)
		foreign = clean
		if !result.file.Present {
			result.file = savedFile{Present: true, Mode: 0644}
		}
	}
	block, err := managed(result.next)
	if err != nil {
		return result, err
	}
	result.file.Data = activeConfig(foreign, block)
	return result, nil
}

func sshChanged(old, next *firewall, sshPorts []uint16) bool {
	switch {
	case old == nil && next == nil:
		return false
	case old == nil:
		return next.touchesSSH(firewall{SSHPort: next.SSHPort}, sshPorts)
	case next == nil:
		return old.touchesSSH(firewall{SSHPort: old.SSHPort}, sshPorts)
	default:
		return next.touchesSSH(*old, sshPorts)
	}
}

func (login loginSession) requiresSSH(previous, next *firewall, sshPorts []uint16, inactive bool) bool {
	return login.remote && (sshChanged(previous, next, sshPorts) || inactive && next != nil && next.Deny)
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
	if old == nil && (len(next.Ports) > 0 || len(next.Relay) == 0) ||
		old != nil && !reflect.DeepEqual(old.Ports, next.Ports) {
		lines = append(lines, "Open ports: "+portsText(next.Ports))
	}
	var oldRelay []relayRule
	var oldBlocks []dockerBinding
	if old != nil {
		oldRelay, oldBlocks = old.Relay, old.DockerBlocks
	}
	if !slices.Equal(oldRelay, next.Relay) {
		lines = append(lines, relayChange(oldRelay, next.Relay))
	}
	for _, block := range next.DockerBlocks {
		if !slices.Contains(oldBlocks, block) {
			lines = append(lines, "Block outside connections to Docker binding "+block.String())
		}
	}
	for _, block := range oldBlocks {
		if !slices.Contains(next.DockerBlocks, block) {
			lines = append(lines, "Remove the outside block on Docker binding "+block.String())
		}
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

func proposedTuning(p plan, before tuning, original historyEntry, docker bool) (tuning, error) {
	next := maps.Clone(before)
	if p.Restore != nil {
		for name := range next {
			if ipv6ForwardingKey(name) {
				continue
			}
			if value, ok := p.Restore.Tuning[name]; ok {
				if docker && value == "0" && (name == ipForward || strings.HasPrefix(name, ipv4Conf) && strings.HasSuffix(name, "/forwarding")) {
					continue
				}
				next[name] = value
			}
		}
	} else if !docker && (p.Firewall == nil || !p.Firewall.natEnabled()) &&
		strings.Contains(string(p.Before[forwardPath].Data), "net.ipv4.ip_forward") {
		setIPv4Forward(next, original.Tuning[ipForward])
	}
	if p.Firewall != nil && p.Firewall.natEnabled() {
		setIPv4Forward(next, "1")
	}
	if p.IPv6 != nil {
		if _, ok := before[ipv6Conf+"all"+ipv6Disable]; !ok {
			return nil, errors.New("IPv6 sysctls are unavailable")
		}
		setIPv6(next, *p.IPv6)
	}
	return next, nil
}

func startApply(p plan, login loginSession) (*pending, error) {
	var out *pending
	err := locked(func() error {
		if err := noPending(); err != nil {
			return err
		}
		if p.PVEHost {
			if !p.KeepFirewall || p.Firewall != nil || p.IPv6 != nil || p.Restore != nil {
				return errors.New("a Debian firewall plan cannot run in Proxmox mode")
			}
			m, err := writablePVEMembership()
			if err != nil {
				return err
			}
			if p.PVE != nil {
				if err := checkPVEState(p.PVE.Before); err != nil {
					return err
				}
			}
			if err := guardPVEChange(m, p.SSH); err != nil {
				return err
			}
		}
		now, err := currentFiles()
		if err != nil {
			return err
		}
		if !reflect.DeepEqual(now, p.Before) {
			return errors.New("configuration changed since the preview. Refresh and try again")
		}
		if p.Fail2ban != nil {
			service, err := readFail2banService()
			if err != nil {
				return err
			}
			if service != p.Fail2ban.Before {
				return errors.New("fail2ban service state changed since the preview. Refresh and try again")
			}
		}
		if p.SSH != nil {
			currentSSH, err := readSSHSnapshot()
			if err != nil {
				return err
			}
			if !reflect.DeepEqual(currentSSH, p.SSH.Before) {
				return errors.New("SSH configuration changed since the preview. Refresh and try again")
			}
			if err := validateSSH(p.SSH.After, p.SSH.ConfirmPort != 0); err != nil {
				return err
			}
			if p.SSH.ConfirmPort != 0 {
				if err := validateSSH(p.SSH.Trial, true); err != nil {
					return err
				}
			}
			settings, err := parseSSHSettings(p.SSH.After.Files[sshdDropinPath])
			if err != nil {
				return err
			}
			if settings.Duo != "" {
				if err := installDuo(); err != nil {
					return err
				}
			}
		}
		var live []byte
		var items []nftItem
		if !p.PVEHost {
			live, err = ownedLive(now[configPath].Data)
			if err != nil {
				return err
			}
			items, err = nftRules()
			if err != nil {
				return err
			}
		}
		_, previous, _, _ := splitConfig(now[configPath].Data)
		if p.Firewall != nil && (previous == nil || previous.NAT != p.Firewall.NAT) {
			for _, name := range []string{p.Firewall.NAT.LAN, p.Firewall.NAT.WAN} {
				if name != "" && !interfaceExists(name) {
					return fmt.Errorf("interface %s is unavailable", name)
				}
			}
		}
		var sshPorts []uint16
		if !p.KeepFirewall && (login.remote || p.Firewall.needsSSHPorts()) {
			sshPorts, err = protectingSSHPorts(login.ssh)
			if err != nil {
				return err
			}
		}
		var oldPorts []uint16
		portMove := p.SSH != nil && p.SSH.ConfirmPort != 0
		if portMove {
			oldPorts = p.SSH.Before.Ports
			for _, number := range p.SSH.After.Ports {
				if err := availableSSHPort(number, oldPorts); err != nil {
					return err
				}
			}
			sshPorts = append(sshPorts, p.SSH.Trial.Ports...)
		}
		if err := checkRuntimeFirewall(p.Firewall, sshPorts, items); err != nil {
			return err
		}
		runtime, finalRules := tableReset, tableReset
		if p.Firewall != nil {
			runtime = p.Firewall.render(login.ssh, oldPorts...)
			finalRules = p.Firewall.render(nil)
		}
		check := []byte(finalRules)
		if p.Restore == nil && !p.KeepFirewall {
			check = p.After[configPath].Data
		}
		if !p.KeepFirewall {
			if _, err := run(check, "nft", "--check", "-f", "-"); err != nil {
				return err
			}
			if portMove {
				if _, err := run([]byte(runtime), "nft", "--check", "-f", "-"); err != nil {
					return err
				}
			}
		}
		var target, oldTuning, newTuning tuning
		if !p.PVEHost {
			kernel, err := readTuning()
			if err != nil {
				return err
			}
			original, err := keepOriginal(now, kernel)
			if err != nil {
				return err
			}
			target, err = proposedTuning(p, kernel, original, dockerMode(items) != "")
			if err != nil {
				return err
			}
			if p.KeepFirewall {
				target = kernel
			}
			if ipv6Disabling(kernel, target) {
				if login.ssh != nil && login.ssh.Peer.Addr().Is6() {
					return errors.New("use an IPv4 SSH login or the local console before disabling IPv6")
				}
				if err := checkIPv6Off(); err != nil {
					return err
				}
			}
			oldTuning, newTuning = tuningChanges(kernel, target)
		}
		if !p.PVEHost {
			enabled, err := bootEnabled()
			if err != nil {
				return err
			}
			if enabled != p.BootBefore {
				return errors.New("nftables.service enablement changed since the preview. Refresh and try again")
			}
		}
		if err := privateDir(statePath); err != nil {
			return err
		}
		var sshHistory *sshSnapshot
		if p.SSH != nil {
			if err := keepOriginalSSH(p.SSH.Before); err != nil {
				return err
			}
			sshHistory = &p.SSH.After
		} else {
			sshHistory, err = activeSSHForHistory()
			if err != nil {
				return err
			}
		}
		stamp := time.Now().UTC()
		requiresSSH := p.PVE != nil && login.remote ||
			!p.KeepFirewall && login.requiresSSH(previous, p.Firewall, sshPorts, len(live) == 0 || isLocked(live))
		if p.SSH != nil {
			requiresSSH = requiresSSH || login.remote || portMove || p.SSH.RequireDuo
		}
		state := &pending{ID: stamp.Format(versionTime),
			RequiresSSH: requiresSSH, Before: now, After: p.After, OldRules: live, OldTuning: oldTuning, Session: login.ssh,
			BootBefore: p.BootBefore, BootAfter: p.BootAfter, SSH: p.SSH, KeepFirewall: p.KeepFirewall,
			Fail2ban: p.Fail2ban, PVEHost: p.PVEHost}
		if p.PVE != nil {
			state.PVE = &pveTrial{Expected: p.PVE.Before}
		}
		if portMove && !p.KeepFirewall {
			state.FinalRules = []byte(finalRules)
		}
		var fail2banHistory *fail2banService
		if change := p.Fail2ban; change != nil {
			if err := keepOriginalFail2ban(change.Before, now[fail2banPath]); err != nil {
				return err
			}
			if change.After.Installed && !change.Before.Installed {
				if err := installFail2ban(); err != nil {
					return err
				}
			}
			fail2banHistory = &change.After
		} else if service, err := readFail2banService(); err == nil {
			fail2banHistory = &service
		}
		if err := writeHistory(historyEntry{ID: state.ID, Time: stamp, User: realUser(),
			Summary: p.Summary, Status: "pending", Files: p.After, BootEnabled: &p.BootAfter, Tuning: target,
			SSH: sshHistory, Fail2ban: fail2banHistory, PVE: p.PVE != nil, Changes: p.Changes}); err != nil {
			return err
		}
		if p.PVE != nil {
			if err := writePVEHistory(state.ID, "before", p.PVE.Before); err != nil {
				return errors.Join(err, updateHistory(state.ID, "failed"))
			}
		}
		if err := armRollback(state); err != nil {
			return errors.Join(err, updateHistory(state.ID, "failed"))
		}
		if p.PVE != nil {
			if err := state.applyPVE(p.PVE.Edits); err != nil {
				return errors.Join(err, rollbackLocked(state))
			}
		}
		if !p.KeepFirewall {
			if _, err := run([]byte(runtime), "nft", "-f", "-"); err != nil {
				return errors.Join(err, rollbackLocked(state))
			}
			if err := writeTuning(newTuning); err != nil {
				return errors.Join(err, rollbackLocked(state))
			}
		}
		if p.SSH != nil {
			state.SSHWriting = true
			if err := state.save(); err != nil {
				return errors.Join(err, rollbackLocked(state))
			}
			if err := prepareDuo(p.SSH); err != nil {
				return errors.Join(err, rollbackLocked(state))
			}
			if err := applySSHFiles(p.SSH.Trial, portMove); err != nil {
				return errors.Join(err, rollbackLocked(state))
			}
		}
		if change := p.Fail2ban; change != nil {
			if err := state.applyFail2banTrial(); err != nil {
				return errors.Join(err, rollbackLocked(state))
			}
		}
		state.ReadyTicks, err = uptimeTicks()
		if err == nil && state.PVE != nil {
			// The early timer covers interruptions during pvesh writes. Give
			// the operator the full window once all trial settings are ready.
			var clock int64
			clock, err = bootClock()
			if err == nil {
				state.Deadline = clock + int64(applyWindow)
				_, err = run(nil, "systemctl", "restart", rollbackUnit(state.ID)+".timer")
			}
		}
		if err == nil {
			err = state.save()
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
	if p.PVE != nil {
		if err := armPVEBootRecovery(p); err != nil {
			return err
		}
	} else if p.SSH != nil || p.Fail2ban != nil {
		if err := armSSHBootRecovery(p); err != nil {
			return err
		}
	}
	if err := p.save(); err != nil {
		return errors.Join(err, removePending(p))
	}
	_, err = run(nil, "systemd-run", "--quiet", "--collect", "--unit="+rollbackUnit(p.ID),
		"--on-active=60s", "--timer-property=AccuracySec=1s", "--property=Restart=on-failure",
		"--property=RestartSec=5s", rollbackBinary, "__rollback", p.ID)
	if err != nil {
		cleanTimer(p.ID)
		return errors.Join(err, removePending(p))
	}
	armed = true
	return nil
}

func rollbackUnit(id string) string { return "nwall-rollback-" + id }

func removePending(p *pending) error {
	if err := os.Remove(p.path()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := syncDir(filepath.Dir(p.path())); err != nil {
		return err
	}
	if p.PVE != nil {
		if err := clearPVEBootRecovery(); err != nil {
			return err
		}
	} else if p.SSH != nil || p.Fail2ban != nil {
		if err := clearSSHBootRecovery(); err != nil {
			return err
		}
	}
	if p.SSH != nil {
		if p.SSH.DuoEnabled {
			dir, err := duoProofDir(p)
			if err != nil {
				return err
			}
			if err := os.RemoveAll(dir); err != nil {
				return err
			}
		}
	}
	_ = os.Remove(rollbackBinary)
	return nil
}

func cleanTimer(id string) {
	_, _ = run(nil, "systemctl", "stop", rollbackUnit(id)+".timer")
}

func confirmApply(admin *sshSession, pve bool) (string, error) {
	var notice string
	err := locked(func() error {
		p, err := currentPending()
		if err != nil || p == nil {
			if err == nil {
				err = errors.New("there is no pending apply")
			}
			return err
		}
		if pve != p.PVEHost || pve && !p.KeepFirewall {
			return errors.New("pending apply belongs to a different nwall mode")
		}
		clock, err := bootClock()
		if err != nil {
			return err
		}
		if p.ReadyTicks == 0 || p.Committed || clock >= p.Deadline {
			return errors.New("this apply is no longer awaiting confirmation")
		}
		if p.PVE != nil || p.SSH != nil || p.Fail2ban != nil {
			id, err := bootID()
			if err != nil {
				return err
			}
			if id != p.BootID {
				return errors.New("this apply was interrupted by a reboot")
			}
		}
		if !canConfirm(p, admin) || !p.provenDuo(admin) {
			return errors.New(p.confirmInstruction())
		}
		if pve {
			m, err := writablePVEMembership()
			if err != nil {
				return err
			}
			if err := guardPVEChange(m, p.SSH); err != nil {
				return err
			}
		}
		if p.PVE != nil {
			if p.PVE.InFlight != nil {
				return errors.New("a Proxmox firewall operation still needs recovery")
			}
			if err := checkPVEState(p.PVE.Expected); err != nil {
				return err
			}
		}
		current, err := currentFiles()
		if err != nil {
			return err
		}
		before := p.Before
		if p.Fail2ban != nil {
			service, err := readFail2banService()
			if err != nil {
				return err
			}
			target := p.Fail2ban.After
			// A restore to the pre-install state keeps the package.
			if !target.Installed && service.Installed {
				target = fail2banService{Installed: true, Enablement: "disabled"}
			}
			if service != target {
				return errors.New("fail2ban service state changed while this apply was pending")
			}
			before = maps.Clone(before)
			before[fail2banPath] = p.Fail2ban.Trial
			for _, jail := range proxmoxJails {
				if file, found := p.After[jail.Filter]; found {
					before[jail.Filter] = file
				}
			}
		}
		// Older rollback records predate the fail2ban file.
		for _, path := range []string{fail2banPath, pveFilter, pbsFilter} {
			if _, known := before[path]; !known {
				delete(current, path)
			}
		}
		if !reflect.DeepEqual(current, before) {
			return errors.New("configuration changed while this apply was pending")
		}
		if p.SSH != nil {
			if err := p.SSH.sameTrial(); err != nil {
				return err
			}
		}
		if !p.PVEHost {
			enabled, err := bootEnabled()
			if err != nil {
				return err
			}
			if enabled != p.BootBefore {
				return errors.New("nftables.service enablement changed while this apply was pending")
			}
			p.WritingDisk = true
			p.BootChanged = p.BootBefore != p.BootAfter
		}
		if err := p.save(); err != nil {
			return err
		}
		fail := func(err error) error { return errors.Join(err, rollbackLocked(p)) }
		if p.WritingDisk {
			if err := p.After.writeChanges(p.Before); err != nil {
				return fail(err)
			}
		}
		if p.BootChanged {
			if err := setBootEnabled(p.BootAfter); err != nil {
				return fail(err)
			}
		}
		if p.SSH != nil {
			if err := p.SSH.commit(); err != nil {
				return fail(err)
			}
		}
		if len(p.FinalRules) != 0 {
			if _, err := run(p.FinalRules, "nft", "-f", "-"); err != nil {
				return fail(err)
			}
		} else if p.Session != nil && !p.KeepFirewall {
			// Remove only the temporary rescue rule, preserving counters.
			if err := removeRescueRule(); err != nil {
				return fail(err)
			}
		}
		if change := p.Fail2ban; change != nil && !reflect.DeepEqual(change.Trial, p.After[fail2banPath]) {
			if err := p.applyFail2banFinal(); err != nil {
				return fail(err)
			}
		}
		p.Committed = true
		if err := p.save(); err != nil {
			p.Committed = false
			return fail(err)
		}
		if err := finishPending(p, "confirmed"); err != nil {
			return err // The timer retries finalizing an already committed apply.
		}
		notice = confirmationNotice(p, admin)
		return nil
	})
	return notice, err
}

func confirmationNotice(p *pending, admin *sshSession) string {
	if p.PVE != nil {
		return "Proxmox firewall changes confirmed."
	}
	if admin == nil || p.Session == nil && !p.RequiresSSH {
		return "Applied and saved for boot. SSH was not tested."
	}
	return "Applied and saved for boot."
}

func canConfirm(p *pending, admin *sshSession) bool {
	if admin != nil && (admin.Peer.Addr().Unmap().IsLoopback() || admin.Local.Addr().Unmap().IsLoopback()) {
		return false
	}
	if p.SSH != nil && p.SSH.ConfirmPort != 0 && (admin == nil || admin.Local.Port() != p.SSH.ConfirmPort) {
		return false
	}
	return !p.RequiresSSH || admin != nil && p.ReadyTicks != 0 && admin.Started > p.ReadyTicks &&
		(p.Session == nil || !p.Session.same(*admin))
}

func (p *pending) confirmInstruction() string {
	if p.SSH != nil && p.SSH.ConfirmPort != 0 {
		return fmt.Sprintf("open a new non-loopback SSH login on port %d and run sudo nwall confirm there", p.SSH.ConfirmPort)
	}
	if p.SSH != nil && p.SSH.DuoEnabled {
		return "open a new non-loopback SSH login, complete Duo, and run sudo nwall confirm there"
	}
	return "open a new non-loopback SSH login and run sudo nwall confirm from that login"
}

func rollback(id string, pve bool) error {
	return locked(func() error {
		p, err := currentPending()
		if err != nil || p == nil {
			return err
		}
		if p.ID != id {
			return nil
		}
		if pve != p.PVEHost || pve && !p.KeepFirewall {
			return errors.New("pending rollback belongs to a different nwall mode")
		}
		if p.PVE != nil && p.ReadyTicks != 0 && !p.Committed {
			now, err := bootClock()
			if err != nil {
				return err
			}
			if now < p.Deadline {
				return nil // The restarted timer owns the new confirmation deadline.
			}
		}
		return rollbackLocked(p)
	})
}

func rollbackLocked(p *pending) error {
	if p.Committed {
		return finishPending(p, "confirmed")
	}
	var err error
	if !p.KeepFirewall {
		err = errors.Join(nftReplace(p.OldRules), writeTuning(p.OldTuning))
	}
	if p.SSHWriting && p.SSH != nil {
		sshErr := applySSHFiles(p.SSH.Before, p.SSH.ConfirmPort != 0)
		err = errors.Join(err, sshErr)
		if sshErr == nil {
			err = errors.Join(err, removeNewDuoSecret(p.SSH.NewCredential))
		}
	}
	if p.WritingDisk {
		err = errors.Join(err, p.Before.writeChanges(p.After))
	}
	if p.BootChanged {
		err = errors.Join(err, setBootEnabled(p.BootBefore))
	}
	if p.Fail2banWriting {
		err = errors.Join(err, p.rollbackFail2ban(false))
	}
	if err != nil {
		return err // Leave the rollback service enough state to retry.
	}
	status := "rolled back"
	if p.PVE != nil {
		status, err = p.rollbackPVE()
		if err != nil {
			return err
		}
	}
	return finishPending(p, status)
}

func finishPending(p *pending, status string) error {
	if err := updateHistory(p.ID, status); err != nil {
		return err
	}
	if err := removePending(p); err != nil {
		return err
	}
	cleanTimer(p.ID)
	return nil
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
