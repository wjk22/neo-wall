package main

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"
)

const fail2banOriginalPath = statePath + "/fail2ban-original.json"
const fail2banPreinstallNote = "The package stays installed, but fail2ban will be stopped and disabled."
const fail2banRollbackNote = "If rolled back, the package stays installed, but fail2ban will be stopped and disabled."
const fail2banRuntimeNote = "Rollback does not restore jails switched by hand at runtime."

type fail2banRequest struct {
	Setup bool
	Jails map[string]bool
}

type fail2banChange struct {
	Before, After  fail2banService
	Trial          savedFile
	Expect         map[string]map[string]string
	RestartSSHD    bool
	HistorySSHMove bool
}

type fail2banOriginal struct {
	Service fail2banService
	File    savedFile
}

func originalFail2ban() (*fail2banOriginal, error) {
	var original fail2banOriginal
	err := loadJSON(fail2banOriginalPath, &original)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return &original, err
}

func keepOriginalFail2ban(service fail2banService, file savedFile) error {
	original, err := originalFail2ban()
	if err != nil || original != nil {
		return err
	}
	return saveJSON(fail2banOriginalPath, fail2banOriginal{Service: service, File: file})
}

func (p *plan) setFail2ban(request fail2banRequest, login loginSession) error {
	portMove := p.SSH != nil && !slices.Equal(p.SSH.Before.Ports, p.SSH.After.Ports)
	if !request.Setup && len(request.Jails) == 0 && !portMove && p.Restore == nil {
		return nil
	}
	before, err := readFail2banService()
	if err != nil {
		return err
	}
	return p.planFail2ban(before, request, login, portMove)
}

func (p *plan) planFail2ban(before fail2banService, request fail2banRequest, login loginSession, portMove bool) error {
	if !before.Installed {
		for _, jail := range proxmoxJails {
			request.Setup = request.Setup || request.Jails[jail.Name]
		}
	}
	if !before.Installed && !request.Setup && len(request.Jails) > 0 {
		return errors.New("fail2ban is no longer installed. Refresh and try again")
	}
	change := fail2banChange{Before: before, After: before}
	beforeFile := p.Before[fail2banPath]
	afterFile := beforeFile
	var notes []string
	if p.Restore != nil {
		target := p.Restore.Fail2ban
		archived := p.Restore.Files[fail2banPath]
		if target != nil || archived.Present {
			afterFile = archived
		} else {
			original, err := originalFail2ban()
			if err != nil {
				return err
			}
			if original != nil {
				target, afterFile = &original.Service, original.File
			}
		}
		if target != nil {
			change.After = *target
		}
		if !change.After.Installed {
			if before.Installed {
				notes = append(notes, "Restore fail2ban to the state before installation. "+fail2banPreinstallNote)
			}
		} else if !before.Installed {
			notes = append(notes, "Install the Debian fail2ban package", fail2banRollbackNote)
		}
		change.Trial = afterFile
		change.RestartSSHD = !bytes.Equal(beforeFile.Data, afterFile.Data)
		if portMove && change.After.Installed && change.After.Running {
			ports := p.SSH.Trial.Ports
			trial, err := editFail2banFile(afterFile, map[string]map[string]string{"sshd": {"port": fail2banPorts(ports)}})
			if err != nil {
				return err
			}
			change.Trial = trial
			change.HistorySSHMove = true
			change.RestartSSHD = true
			notes = append(notes, "If the restored sshd jail is enabled, verify coverage on "+sshPortsText(ports)+" during the trial.")
		}
	} else if before.Installed || request.Setup {
		edits := make(map[string]map[string]string)
		for jail, enabled := range request.Jails {
			if !jailName.MatchString(jail) {
				return fmt.Errorf("invalid jail name %q", jail)
			}
			edits[jail] = map[string]string{"enabled": strconv.FormatBool(enabled)}
			if err := p.configureProxmoxJail(jail, edits[jail]); err != nil {
				return err
			}
		}

		sshd := edits["sshd"]
		if sshd == nil {
			sshd = make(map[string]string)
		}
		if request.Setup {
			if !before.Installed {
				sshd["backend"], sshd["banaction"] = "systemd", "nftables"
				notes = append(notes, "Install fail2ban with the sshd jail", fail2banRollbackNote)
			} else {
				notes = append(notes, "Start and enable fail2ban")
			}
			change.After = fail2banService{Installed: true, Running: true, Enablement: "enabled"}
			if !before.Installed {
				sshd["enabled"] = "true"
			}
		}
		var ports []uint16
		var err error
		switch {
		case portMove:
			ports = p.SSH.After.Ports
		case request.Setup || request.Jails["sshd"]:
			ports, err = protectingSSHPorts(login.ssh)
			if err != nil {
				return err
			}
			if len(ports) == 0 {
				return errors.New("no listening SSH ports found for the sshd jail")
			}
		}
		if len(ports) > 0 {
			sshd["port"] = fail2banPorts(ports)
			change.RestartSSHD = before.Installed
		}
		if len(sshd) > 0 {
			edits["sshd"] = sshd
		}
		if len(edits) > 0 {
			afterFile, err = editFail2banFile(beforeFile, edits)
			if err != nil {
				return err
			}
		}
		change.Trial = afterFile
		if portMove && len(sshd) > 0 {
			sshd["port"] = fail2banPorts(p.SSH.Trial.Ports)
			change.Trial, err = editFail2banFile(beforeFile, edits)
			if err != nil {
				return err
			}
			sshd["port"] = fail2banPorts(ports)
		}
		change.Expect = edits
		for _, jail := range sortedJails(request.Jails) {
			action := "Disable "
			if request.Jails[jail] {
				action = "Enable "
			}
			notes = append(notes, action+terminalText(jail)+" jail")
		}
		if portMove {
			notes = append(notes, "Fail2ban sshd jail ports: "+sshPortsText(ports))
		}
	}
	p.After[fail2banPath] = afterFile
	filtersChanged := !reflect.DeepEqual(p.Before[pveFilter], p.After[pveFilter]) ||
		!reflect.DeepEqual(p.Before[pbsFilter], p.After[pbsFilter])
	if change.Before == change.After && reflect.DeepEqual(beforeFile, afterFile) && reflect.DeepEqual(beforeFile, change.Trial) && !filtersChanged {
		return nil
	}
	if p.Restore != nil && len(notes) == 0 {
		notes = append(notes, "Restore fail2ban configuration and service state")
	}
	p.Fail2ban = &change
	p.Changes = append(append(notes, fail2banRuntimeNote), p.Changes...)
	return nil
}

func sortedJails[T any](jails map[string]T) []string {
	names := make([]string, 0, len(jails))
	for name := range jails {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

// Update only the selected keys in nwall's drop-in. Other keys and comments
// survive subsequent applies, including accounts created with older nwall.
func editFail2banFile(file savedFile, edits map[string]map[string]string) (savedFile, error) {
	out := make([]string, 0)
	seen := make(map[string]bool)
	section := ""
	skipIndent := -1
	appendSettings := func() {
		settings := edits[section]
		if len(settings) > 0 {
			for _, name := range sortedJails(settings) {
				out = append(out, name+" = "+settings[name])
			}
		}
	}
	for _, line := range strings.Split(strings.TrimSuffix(string(file.Data), "\n"), "\n") {
		value := strings.TrimSpace(line)
		if strings.HasPrefix(value, "[") {
			name, _, ok := strings.Cut(value[1:], "]")
			if !ok {
				return file, fmt.Errorf("invalid section in %s", fail2banPath)
			}
			appendSettings()
			section, skipIndent = name, -1
			if seen[section] && edits[section] != nil {
				return file, fmt.Errorf("duplicate section %q in %s", section, fail2banPath)
			}
			seen[section] = true
		} else if value != "" && !strings.HasPrefix(value, "#") && !strings.HasPrefix(value, ";") {
			indent := len(line) - len(strings.TrimLeft(line, " \t"))
			if skipIndent >= 0 && indent > skipIndent {
				continue
			}
			skipIndent = -1
			if offset := strings.IndexAny(value, "=:"); offset >= 0 {
				key := strings.ToLower(strings.TrimSpace(value[:offset]))
				if _, replace := edits[section][key]; replace {
					skipIndent = indent
					continue
				}
			}
		}
		out = append(out, line)
	}
	appendSettings()
	for _, name := range sortedJails(edits) {
		if !seen[name] {
			out = append(out, "", "["+name+"]")
			section = name
			appendSettings()
		}
	}
	mode := file.Mode
	if !file.Present {
		mode = 0644
	}
	return savedFile{Present: true, Mode: mode, Data: []byte(strings.TrimSpace(strings.Join(out, "\n")) + "\n")}, nil
}

func installFail2ban() error {
	_, err := runTimeout(3*time.Minute, nil, "apt-get", "update")
	if err == nil {
		_, err = runTimeout(3*time.Minute, nil, "env", "DEBIAN_FRONTEND=noninteractive",
			"apt-get", "-y", "--no-install-recommends", "install", "fail2ban", "python3-systemd")
	}
	// Debian may enable and start its default sshd jail during installation.
	// Keep the newly installed service stopped until the trial is armed.
	if _, stat := os.Stat("/usr/bin/fail2ban-client"); stat == nil {
		err = errors.Join(err, setFail2banService(fail2banService{}, false))
	}
	return err
}

func setFail2banService(target fail2banService, atBoot bool) error {
	if !target.Installed {
		if _, err := os.Stat("/usr/bin/fail2ban-client"); errors.Is(err, os.ErrNotExist) {
			return nil
		}
		args := []string{"disable", "--now", fail2banUnit}
		if atBoot {
			args = append([]string{"--no-block"}, args...)
		}
		_, err := run(nil, "systemctl", args...)
		return err
	}
	current, err := readFail2banService()
	if err != nil {
		return err
	}
	if current.Enablement != target.Enablement {
		var args []string
		switch target.Enablement {
		case "enabled":
			args = []string{"enable"}
		case "enabled-runtime":
			args = []string{"enable", "--runtime"}
		case "disabled":
			args = []string{"disable"}
		case "masked":
			args = []string{"mask"}
		case "masked-runtime":
			args = []string{"mask", "--runtime"}
		default:
			return fmt.Errorf("cannot restore fail2ban unit state %q", target.Enablement)
		}
		if strings.HasPrefix(current.Enablement, "masked") && !strings.HasPrefix(target.Enablement, "masked") {
			unmask := []string{"unmask"}
			if current.Enablement == "masked-runtime" {
				unmask = append(unmask, "--runtime")
			}
			if _, err := run(nil, "systemctl", append(unmask, fail2banUnit)...); err != nil {
				return err
			}
		}
		if _, err := run(nil, "systemctl", append(args, fail2banUnit)...); err != nil {
			return err
		}
	}
	if atBoot {
		// Avoid waiting on a unit ordered after this boot recovery service.
		if !target.Running && target.Enablement == "disabled" {
			_, err = run(nil, "systemctl", "--no-block", "stop", fail2banUnit)
		}
		return err
	}
	if current.Running != target.Running {
		action := "stop"
		if target.Running {
			action = "start"
		}
		_, err = run(nil, "systemctl", action, fail2banUnit)
	}
	return err
}

func writeFail2banFile(file savedFile) error {
	current, err := readFile(fail2banPath)
	if err != nil || reflect.DeepEqual(current, file) {
		return err
	}
	if file.Present {
		if err := os.MkdirAll(filepath.Dir(fail2banPath), 0755); err != nil {
			return err
		}
	}
	return file.write(fail2banPath)
}

func activateFail2ban(target fail2banService, restartSSHD bool) error {
	if !target.Installed {
		return setFail2banService(target, false)
	}
	current, err := readFail2banService()
	if err != nil {
		return err
	}
	if err := setFail2banService(target, false); err != nil {
		return err
	}
	if !target.Running || !current.Running {
		return nil
	}
	if restartSSHD {
		// nftables' action has no actionreload and leaves its old port rule
		// in place on an ordinary reload. A jail restart recreates the rule
		// and Fail2ban restores its unexpired bans from its own database.
		if _, err := run(nil, "fail2ban-client", "reload", "--restart", "--if-exists", "sshd"); err != nil {
			return err
		}
	}
	_, err = run(nil, "fail2ban-client", "reload")
	return err
}

func (p *pending) applyFail2banTrial() error {
	p.Fail2banWriting = true
	if err := p.save(); err != nil {
		return err
	}
	change := p.Fail2ban
	expect := change.Expect
	if p.SSH != nil && expect["sshd"]["port"] != "" {
		expect = maps.Clone(expect)
		expect["sshd"] = maps.Clone(expect["sshd"])
		expect["sshd"]["port"] = fail2banPorts(p.SSH.Trial.Ports)
	}
	var ports []uint16
	if change.HistorySSHMove {
		ports = p.SSH.Trial.Ports
	}
	return p.applyFail2banFile(change.Trial, expect, ports)
}

func (p *pending) applyFail2banFinal() error {
	var ports []uint16
	if p.Fail2ban.HistorySSHMove {
		ports = p.SSH.After.Ports
	}
	return p.applyFail2banFile(p.After[fail2banPath], p.Fail2ban.Expect, ports)
}

func (p *pending) applyFail2banFile(file savedFile, expect map[string]map[string]string, ports []uint16) error {
	change := p.Fail2ban
	if change.After.Installed {
		if err := writeProxmoxFilters(p.After); err != nil {
			return err
		}
		if err := writeFail2banFile(file); err != nil {
			return err
		}
		if err := checkFail2banConfig(expect); err != nil {
			return err
		}
		if len(ports) > 0 {
			var issue string
			if err := fail2banRead(&issue, "ssh-ports", fail2banPorts(ports)); err != nil {
				return err
			}
			if issue != "" {
				return errors.New(issue)
			}
		}
	}
	p.Fail2banLoading = true
	if err := p.save(); err != nil {
		return err
	}
	if err := activateFail2ban(change.After, change.RestartSSHD); err != nil {
		return err
	}
	if !change.After.Installed {
		return errors.Join(writeFail2banFile(file), writeProxmoxFilters(p.After))
	}
	return nil
}

func (p *pending) rollbackFail2ban(atBoot bool) error {
	before := p.Fail2ban.Before
	if !before.Installed {
		if err := setFail2banService(before, atBoot); err != nil {
			return err
		}
		return errors.Join(writeFail2banFile(p.Before[fail2banPath]), writeProxmoxFilters(p.Before))
	}
	if err := writeProxmoxFilters(p.Before); err != nil {
		return err
	}
	if err := writeFail2banFile(p.Before[fail2banPath]); err != nil {
		return err
	}
	if atBoot {
		return setFail2banService(before, true)
	}
	if !p.Fail2banLoading {
		return nil
	}
	if err := checkFail2banConfig(nil); err != nil {
		return err
	}
	return activateFail2ban(before, p.Fail2ban.RestartSSHD)
}

func checkFail2banConfig(expect map[string]map[string]string) error {
	if len(expect) > 0 {
		var view fail2banView
		if err := fail2banRead(&view, "config"); err != nil {
			return err
		}
		if view.Error != "" {
			return errors.New(view.Error)
		}
		for name, settings := range expect {
			j := view.jail(name)
			if j == nil {
				return fmt.Errorf("jail %s no longer exists", name)
			}
			if j.Error != "" {
				return fmt.Errorf("jail %s: %s", name, j.Error)
			}
			for key, value := range settings {
				if setting := j.Settings[key]; setting.Value != value {
					return fmt.Errorf("%s's %s is overridden by %s", name, key, filepath.Clean(setting.File))
				}
			}
		}
	}
	_, err := run(nil, "fail2ban-client", "-t")
	return err
}
