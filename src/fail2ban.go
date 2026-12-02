package main

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const (
	fail2banPath = "/etc/fail2ban/jail.d/nwall.local"
	fail2banUnit = "fail2ban.service"
)

type fail2banService struct {
	Installed, Running bool
	Enablement         string
}

type fail2banSetting struct {
	Value, File string
}

type fail2banBan struct {
	Address, Start, End string
}

type fail2banJail struct {
	Name, Error                string
	LiveSource                 string `json:"live_source"`
	RuntimeError               string `json:"runtime_error"`
	Enabled, Journal, Active   bool
	Count                      *int
	Settings                   map[string]fail2banSetting
	Paths, Missing, Actions    []string
	Retries, Findtime, Bantime int
	Bans                       []fail2banBan
	Bundled                    bool
}

type fail2banView struct {
	Service      *fail2banService
	Version      string
	Error        string
	RuntimeRead  bool   `json:"runtime_read"`
	RuntimeError string `json:"runtime_error"`
	Jails        []fail2banJail
}

//go:embed fail2ban_inspect.py
var fail2banInspector string

func readFail2banService() (fail2banService, error) {
	var service fail2banService
	// This is the executable shipped by the Debian package.
	if _, err := os.Stat("/usr/bin/fail2ban-client"); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return service, nil
		}
		return service, err
	}
	service.Installed = true
	out, err := run(nil, "systemctl", "show", "-p", "LoadState", "-p", "ActiveState",
		"-p", "UnitFileState", fail2banUnit)
	if err != nil {
		return service, err
	}
	for _, line := range strings.Split(string(out), "\n") {
		key, value, _ := strings.Cut(line, "=")
		switch key {
		case "LoadState":
			if value != "loaded" && value != "masked" {
				return service, fmt.Errorf("fail2ban.service load state is %s", value)
			}
		case "ActiveState":
			service.Running = value == "active" || value == "reloading"
		case "UnitFileState":
			service.Enablement = value
		}
	}
	return service, nil
}

func inspectFail2ban() fail2banView {
	service, err := readFail2banService()
	if err != nil {
		return fail2banView{Error: displayError(err)}
	}
	v := fail2banView{Service: &service}
	if !service.Installed {
		v.addProxmoxJails()
		return v
	}
	mode := "config"
	if service.Running {
		mode = "live"
	}
	if err := fail2banRead(&v, mode); err != nil {
		v.Error = displayError(err)
	}
	v.addProxmoxJails()
	slices.SortFunc(v.Jails, func(a, b fail2banJail) int {
		if a.Active != b.Active {
			if a.Active {
				return -1
			}
			return 1
		}
		if a.Enabled != b.Enabled {
			if a.Enabled {
				return -1
			}
			return 1
		}
		if a.Bundled != b.Bundled {
			if a.Bundled {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Name, b.Name)
	})
	return v
}

func fail2banRead(out any, args ...string) error {
	args = append([]string{"-I", "-c", fail2banInspector}, args...)
	data, err := run(nil, "/usr/bin/python3", args...)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, out)
}

func (v fail2banView) jail(name string) *fail2banJail {
	for i := range v.Jails {
		if v.Jails[i].Name == name {
			return &v.Jails[i]
		}
	}
	return nil
}

func (v fail2banView) counts() (jails int, bans int, known bool) {
	known = v.RuntimeRead
	for _, j := range v.Jails {
		if j.Active {
			jails++
			if j.Count == nil {
				known = false
			} else {
				bans += *j.Count
			}
		}
	}
	return
}

var jailName = regexp.MustCompile("^[a-zA-Z0-9_][a-zA-Z0-9_.-]*$")

func unban(jail, address string) error {
	if !jailName.MatchString(jail) {
		return errors.New("invalid jail name")
	}
	if _, err := netip.ParseAddr(address); err != nil {
		if _, err := netip.ParsePrefix(address); err != nil {
			return errors.New("invalid banned address")
		}
	}
	return locked(func() error {
		out, err := run(nil, "fail2ban-client", "set", jail, "unbanip", address)
		if err == nil && strings.TrimSpace(string(out)) == "0" {
			return errors.New("this address is no longer banned")
		}
		return err
	})
}

func fail2banPorts(ports []uint16) string {
	sorted := slices.Clone(ports)
	slices.Sort(sorted)
	var text []string
	for _, port := range slices.Compact(sorted) {
		text = append(text, strconv.Itoa(int(port)))
	}
	return strings.Join(text, ",")
}
