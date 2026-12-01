package main

import (
	"fmt"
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
	u.mode = ""
	if u.sshErr != nil {
		u.err = displayError(u.sshErr)
		return nil
	}
	if u.view.Pending != nil {
		u.mode = "confirm"
		return nil
	}
	u.busy = true
	return func() tea.Msg {
		p, err := newSSHPlan(request, u.login)
		if request.Duo != nil {
			*request.Duo = duoCredentials{}
		}
		return planMsg{p, err}
	}
}

func (p plan) diff() string {
	if p.SSH == nil {
		return configDiff(p.Before[configPath].Data, p.After[configPath].Data)
	}
	var b strings.Builder
	b.WriteString(udiff.Unified("current "+configPath, "proposed "+configPath,
		string(p.Before[configPath].Data), string(p.After[configPath].Data)))
	for _, path := range []string{sshdDropinPath, sshSocketPath, sshdPAMPath, sshdRootPAMPath} {
		b.WriteString(udiff.Unified("current "+path, "proposed "+path,
			string(p.SSH.Before.Files[path].Data), string(p.SSH.After.Files[path].Data)))
	}
	if b.Len() == 0 {
		return "Configuration is unchanged.\n"
	}
	return b.String()
}
