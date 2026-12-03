package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"reflect"
	"slices"
)

const sshPAMBackupPath = statePath + "/ssh-pam-original.json"

func originalSSH() (*sshSnapshot, error) {
	var original sshSnapshot
	err := loadJSON(sshOriginalPath, &original)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return &original, err
}

func keepOriginalSSH(which sshSnapshot) error {
	original, err := originalSSH()
	if err != nil || original != nil {
		return err
	}
	return saveJSON(sshOriginalPath, which)
}

func activeSSHForHistory() (*sshSnapshot, error) {
	original, err := originalSSH()
	if original == nil || err != nil {
		return nil, err
	}
	current, err := readSSHSnapshot()
	if err == nil {
		return &current, nil
	}
	// A stopped SSH service must not prevent a firewall apply from the console.
	current = *original
	current.Files, err = readSSHFiles()
	if err != nil {
		return nil, err
	}
	settings, err := parseSSHSettings(current.Files[sshdDropinPath])
	if err == nil && len(settings.Ports) != 0 {
		current.Ports = settings.Ports
		if current.Files[sshSocketPath].Present {
			current.Socket = true
			current.Bindings, err = sshSocketBindings()
			if err != nil {
				current.Bindings = replaceSocketPorts(original.Bindings, settings.Ports[0])
			}
		}
	}
	return &current, nil
}

func sshPAMOriginal(before sshSnapshot, settings sshSettings) (savedFile, error) {
	current := before.Files[sshdPAMPath]
	if settings.Duo == "" {
		if before.Files[sshPAMBackupPath].Present {
			return savedFile{}, errors.New("an unexpected nwall PAM backup exists")
		}
		return current, nil
	}
	var original savedFile
	if backup := before.Files[sshPAMBackupPath]; !backup.Present || json.Unmarshal(backup.Data, &original) != nil {
		return savedFile{}, errors.New("the original SSH PAM configuration is unavailable")
	}
	expected, err := renderSSHPAM(original, settings, false)
	if err != nil || !reflect.DeepEqual(expected, current) {
		return savedFile{}, errors.New("/etc/pam.d/sshd changed outside nwall while Duo was enabled")
	}
	root, err := renderSSHRootPAM(original, settings, false)
	if err != nil || !reflect.DeepEqual(root, before.Files[sshdRootPAMPath]) {
		return savedFile{}, errors.New("the root SSH PAM configuration changed outside nwall while Duo was enabled")
	}
	return original, nil
}

func newSSHPlan(request sshRequest, login loginSession) (plan, error) {
	return newSSHPlanForHost(request, login, false)
}

func newSSHPlanForHost(request sshRequest, login loginSession, pve bool) (plan, error) {
	var p plan
	if pve {
		m, err := writablePVEMembership()
		if err != nil {
			return p, err
		}
		cluster, err := configuredPVECluster()
		if err != nil {
			return p, err
		}
		if err := guardPVESSHRequest(cluster || m.Cluster != nil && m.Cluster.Nodes > 1, request); err != nil {
			return p, err
		}
	}
	before, err := readSSHSnapshot()
	if err != nil {
		return p, err
	}
	settings, err := parseSSHSettings(before.Files[sshdDropinPath])
	if err != nil {
		return p, err
	}
	pamOriginal, err := sshPAMOriginal(before, settings)
	if err != nil {
		return p, err
	}
	after := before
	after.Files = maps.Clone(before.Files)
	duoWasOn := settings.Duo != ""
	if request.Port == 0 && !duoWasOn && pamHasDuo(pamOriginal) {
		return p, errors.New("Duo is managed outside nwall in /etc/pam.d/sshd")
	}
	summary := ""
	var creds []byte
	switch {
	case request.RootKeys != nil:
		if duoWasOn {
			return p, errors.New("Duo requires a public key for root")
		}
		if *request.RootKeys {
			if _, err := rootKeyOrSudo(); err != nil {
				return p, err
			}
			summary = "Require a key for root SSH"
		} else {
			summary = "Allow root SSH passwords when enabled for all users"
		}
		settings.RootKeys = request.RootKeys
	case request.AllKeys != nil:
		if *request.AllKeys {
			if err := requireAuthorizedKey(realUser()); err != nil {
				return p, err
			}
			summary = "Require SSH keys for all users"
		} else {
			summary = "Allow SSH passwords for users"
		}
		settings.AllKeys = request.AllKeys
	case request.Duo != nil:
		creds, err = request.Duo.config()
		if err != nil {
			return p, err
		}
		if !duoWasOn {
			if before.Files[sshdRootPAMPath].Present {
				return p, errors.New("another PAM configuration exists at " + sshdRootPAMPath)
			}
			if settings.AllKeys == nil {
				effective, err := sshdEffective(sshdConfigPath, "")
				if err != nil {
					return p, err
				}
				if sshKeysOnly(effective) {
					allKeys := true
					settings.AllKeys = &allKeys
				}
			}
			root, err := sshdEffective(sshdConfigPath, "root")
			if err != nil {
				return p, err
			}
			switch firstSSHValue(root, "permitrootlogin") {
			case "forced-commands-only":
				return p, errors.New("Duo setup requires an explicit root login policy for forced-command keys")
			case "no":
				settings.DuoRoot = false
			default:
				hasRootKey, err := rootKeyOrSudo()
				if err != nil {
					return p, err
				}
				settings.DuoRoot = hasRootKey
				rootKeys := true
				settings.RootKeys = &rootKeys
			}
			data, err := json.Marshal(pamOriginal)
			if err != nil {
				return p, err
			}
			after.Files[sshPAMBackupPath] = savedFile{true, 0600, data}
		}
		settings.Duo = newDuoID()
		summary = "Enable Duo for SSH"
	case request.DisableDuo:
		if !duoWasOn {
			return p, errors.New("Duo is managed outside nwall")
		}
		settings.Duo, settings.DuoRoot = "", false
		after.Files[sshPAMBackupPath] = savedFile{}
		summary = "Turn off Duo and restore the original SSH PAM configuration"
	case request.Port != 0:
		if slices.Equal(before.Ports, []uint16{request.Port}) {
			return p, errors.New("SSH is already on this port")
		}
		if err := availableSSHPort(request.Port, before.Ports); err != nil {
			return p, err
		}
		after.Ports = []uint16{request.Port}
		settings.Ports = after.Ports
		if after.Socket {
			after.Bindings = replaceSocketPorts(before.Bindings, request.Port)
			after.Files[sshSocketPath] = renderSocket(after.Bindings)
		}
		summary = fmt.Sprintf("Move SSH to %d/tcp", request.Port)
	default:
		return p, errors.New("choose an SSH action")
	}
	after.Files[sshdDropinPath] = renderSSHDropin(settings, after.Socket)
	after.Files[sshdPAMPath], err = renderSSHPAM(pamOriginal, settings, false)
	if err != nil {
		return p, err
	}
	if duoWasOn || settings.Duo != "" {
		after.Files[sshdRootPAMPath], err = renderSSHRootPAM(pamOriginal, settings, false)
		if err != nil {
			return p, err
		}
	}
	change, err := planSSHChange(before, after)
	if err != nil {
		return p, err
	}
	if len(creds) != 0 {
		change.NewCredential, change.credential = settings.Duo, creds
	}
	if request.Port != 0 && !pve {
		saved, _, err := readSavedFirewall()
		if err != nil {
			return p, err
		}
		relay := inspectRelay()
		f := sshMoveFirewall(saved, login.ssh, relay, request.Port, before.Ports)
		p, err = newPlan(&f, nil, nil, summary, login, relay)
		if err != nil {
			return p, err
		}
	} else {
		p, err = newServicePlanForHost(summary, pve)
		if err != nil {
			return p, err
		}
	}
	if pve {
		p.PVEHost = true
		if request.Port != 0 {
			before, err := readPVEFiles()
			if err != nil {
				return p, err
			}
			p.setPVE([]pveEdit{{Scope: pveNode, Port: port{"tcp", request.Port}}}, before)
		}
	}
	p.attachSSH(change, login)
	if err := p.setFail2ban(request.Fail2ban, login); err != nil {
		return p, err
	}
	if request.Duo != nil && !installedDuo() {
		p.Changes = append([]string{"Install Duo Unix from Cisco's signed Debian repository"}, p.Changes...)
	}
	return p, nil
}

func sshMoveFirewall(saved *firewall, admin *sshSession, relay relayView, next uint16, listening []uint16) firewall {
	f := firewallProposal(saved, admin, relay)
	f.SSH, f.SSHPort = true, next
	f.Ports = slices.DeleteFunc(f.Ports, func(p port) bool {
		return p.Protocol == "tcp" && (p.Number == next || slices.Contains(listening, p.Number))
	})
	return f
}

func availableSSHPort(number uint16, listening []uint16) error {
	if slices.Contains(listening, number) {
		return nil
	}
	sockets, err := procSockets("tcp")
	if err != nil {
		return err
	}
	for _, s := range sockets {
		if s.listening() && s.Local.Port() == number {
			return fmt.Errorf("%d/tcp is already listening on this host", number)
		}
	}
	items, err := nftRules()
	if err != nil {
		return err
	}
	docker, err := dockerPublishedPorts(items)
	if err != nil {
		return err
	}
	for _, container := range docker {
		for _, p := range container.Ports {
			if p.Type == "tcp" && p.PublicPort == number {
				return fmt.Errorf("%d/tcp is already published by Docker", number)
			}
		}
	}
	return nil
}

func planSSHRestore(entry *historyEntry) (*sshChange, error) {
	after := entry.SSH
	if after == nil {
		original, err := originalSSH()
		if original == nil || err != nil {
			return nil, err
		}
		after = original
	}
	before, err := readSSHSnapshot()
	if err != nil {
		return nil, err
	}
	if reflect.DeepEqual(before.Files, after.Files) {
		return nil, nil
	}
	if before.Socket != after.Socket {
		return nil, errors.New("SSH activation changed since this History version")
	}
	if _, err := parseSSHSettings(before.Files[sshdDropinPath]); err != nil {
		return nil, err
	}
	for _, p := range after.Ports {
		if err := availableSSHPort(p, before.Ports); err != nil {
			return nil, err
		}
	}
	return planSSHChange(before, *after)
}

func planSSHChange(before, after sshSnapshot) (*sshChange, error) {
	if len(after.Ports) == 0 {
		return nil, errors.New("the SSH change needs at least one listener")
	}
	settings, err := parseSSHSettings(after.Files[sshdDropinPath])
	if err != nil {
		return nil, err
	}
	prior, err := parseSSHSettings(before.Files[sshdDropinPath])
	if err != nil {
		return nil, err
	}
	trial := after
	trial.Files = maps.Clone(after.Files)
	change := &sshChange{Before: before, Trial: trial, After: after, DuoEnabled: settings.Duo != "",
		RequireDuo: settings.Duo != "" && prior.Duo != settings.Duo}
	if before.Socket {
		if err := validateSocketRestart(); err != nil {
			return nil, err
		}
	}
	if !slices.Equal(before.Ports, after.Ports) {
		change.ConfirmPort = after.Ports[0]
		for _, number := range after.Ports {
			if !slices.Contains(before.Ports, number) {
				change.ConfirmPort = number
				break
			}
		}
		trial.Ports = append(slices.Clone(after.Ports), before.Ports...)
		slices.Sort(trial.Ports)
		trial.Ports = slices.Compact(trial.Ports)
		if trial.Socket {
			trial.Bindings = append(slices.Clone(after.Bindings), before.Bindings...)
			slices.Sort(trial.Bindings)
			trial.Bindings = slices.Compact(trial.Bindings)
			trial.Files[sshSocketPath] = renderSocket(trial.Bindings)
		} else {
			trialSettings := settings
			trialSettings.Ports = trial.Ports
			trial.Files[sshdDropinPath] = renderSSHDropin(trialSettings, false)
		}
	}
	if settings.Duo != "" {
		var original savedFile
		if backup := after.Files[sshPAMBackupPath]; !backup.Present || json.Unmarshal(backup.Data, &original) != nil {
			return nil, errors.New("the original SSH PAM configuration is unavailable")
		}
		expected, err := renderSSHPAM(original, settings, false)
		if err != nil || !reflect.DeepEqual(expected, after.Files[sshdPAMPath]) {
			return nil, errors.New("the proposed SSH PAM configuration does not match the Duo policy")
		}
		root, err := renderSSHRootPAM(original, settings, false)
		if err != nil || !reflect.DeepEqual(root, after.Files[sshdRootPAMPath]) {
			return nil, errors.New("the proposed root SSH PAM configuration does not match the Duo policy")
		}
		trial.Files[sshdPAMPath], err = renderSSHPAM(original, settings, true)
		if err != nil {
			return nil, err
		}
		trial.Files[sshdRootPAMPath], err = renderSSHRootPAM(original, settings, true)
		if err != nil {
			return nil, err
		}
	}
	change.Trial = trial
	if err := validateSSH(after, change.ConfirmPort != 0); err != nil {
		return nil, err
	}
	if change.ConfirmPort != 0 {
		if err := validateSSH(trial, true); err != nil {
			return nil, err
		}
	}
	return change, nil
}

func (p *plan) attachSSH(change *sshChange, login loginSession) {
	p.SSH = change
	if change == nil {
		return
	}
	var notes []string
	if change.ConfirmPort != 0 {
		notes = append(notes, fmt.Sprintf("Keep the old SSH listener open until you confirm on %d/tcp", change.ConfirmPort))
	}
	if change.RequireDuo {
		notes = append(notes, "Confirm from a new SSH login that passed Duo")
	} else if login.remote && change.ConfirmPort == 0 {
		notes = append(notes, "Confirm from a new SSH login after applying")
	}
	if settings, err := parseSSHSettings(change.After.Files[sshdDropinPath]); err == nil {
		if directives, err := foreignSSHDirectives(); err == nil {
			for _, conflict := range sshConflicts(settings, change.After.Socket, directives) {
				notes = append(notes, "Conflicting SSH setting · "+terminalText(conflict))
			}
		}
	}
	p.Changes = append(notes, p.Changes...)
}

func (c *sshChange) sameTrial() error {
	current, err := readSSHFiles()
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(current, c.Trial.Files) {
		return errors.New("SSH configuration changed while this apply was pending")
	}
	return nil
}

func (c *sshChange) commit() error {
	if err := validateSSH(c.After, c.ConfirmPort != 0); err != nil {
		return err
	}
	// PAM is read on each login. Only a listener move needs a second reload.
	if reflect.DeepEqual(c.Trial.Files, c.After.Files) {
		return nil
	}
	if c.ConfirmPort == 0 &&
		bytes.Equal(c.Trial.Files[sshdDropinPath].Data, c.After.Files[sshdDropinPath].Data) {
		return writeSSHFiles(c.After.Files, c.Trial.Files)
	}
	return applySSHFiles(c.After, c.ConfirmPort != 0)
}
