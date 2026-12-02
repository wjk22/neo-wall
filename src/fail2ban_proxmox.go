package main

import (
	"bytes"
	"embed"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
)

const (
	pveFilter = "/etc/fail2ban/filter.d/nwall-pve.conf"
	pbsFilter = "/etc/fail2ban/filter.d/nwall-pbs.conf"
)

//go:embed fail2ban/*.conf
var proxmoxFilters embed.FS

type proxmoxJail struct {
	Name, Package, Port, Filter string
}

var proxmoxJails = []proxmoxJail{
	{"nwall-pve", "pve-manager", "8006", pveFilter},
	{"nwall-pbs", "proxmox-backup-server", "8007", pbsFilter},
}

func (j proxmoxJail) settings() map[string]string {
	return map[string]string{
		"filter": j.Name, "backend": "systemd", "banaction": "nftables",
		"port": j.Port, "protocol": "tcp", "maxretry": "5", "findtime": "10m", "bantime": "10m",
	}
}

func (v *fail2banView) addProxmoxJails() {
	for _, jail := range proxmoxJails {
		if !packageInstalled(jail.Package) {
			v.Jails = slices.DeleteFunc(v.Jails, func(existing fail2banJail) bool { return existing.Name == jail.Name })
			continue
		}
		if existing := v.jail(jail.Name); existing != nil {
			existing.Bundled = true
			continue
		}
		settings := map[string]fail2banSetting{"enabled": {Value: "false", File: "included with nwall"}}
		for key, value := range jail.settings() {
			settings[key] = fail2banSetting{Value: value, File: "included with nwall"}
		}
		v.Jails = append(v.Jails, fail2banJail{
			Name: jail.Name, Journal: true, Settings: settings, Retries: 5, Findtime: 600, Bantime: 600, Bundled: true,
		})
	}
}

func (p *plan) configureProxmoxJail(name string, edits map[string]string) error {
	for _, jail := range proxmoxJails {
		if jail.Name != name {
			continue
		}
		if !packageInstalled(jail.Package) {
			return fmt.Errorf("%s is unavailable on this host", name)
		}
		if edits["enabled"] != "true" {
			return nil
		}
		data, err := proxmoxFilters.ReadFile("fail2ban/" + filepath.Base(jail.Filter))
		if err != nil {
			return err
		}
		before := p.Before[jail.Filter]
		if before.Present && !bytes.Equal(before.Data, data) {
			return fmt.Errorf("%s exists with different contents", jail.Filter)
		}
		if !before.Present {
			p.After[jail.Filter] = savedFile{Present: true, Mode: 0644, Data: data}
		}
		maps.Copy(edits, jail.settings())
		return nil
	}
	return nil
}

func writeProxmoxFilters(target files) error {
	for _, jail := range proxmoxJails {
		file, known := target[jail.Filter]
		if !known {
			continue // Older pending records did not manage these files.
		}
		current, err := readFile(jail.Filter)
		if err != nil {
			return err
		}
		if current.Present == file.Present && current.Mode == file.Mode && bytes.Equal(current.Data, file.Data) {
			continue
		}
		if current.Present {
			bundled, err := proxmoxFilters.ReadFile("fail2ban/" + filepath.Base(jail.Filter))
			if err != nil {
				return err
			}
			if !bytes.Equal(current.Data, bundled) {
				return fmt.Errorf("%s changed outside nwall", jail.Filter)
			}
		}
		if file.Present {
			if err := os.MkdirAll(filepath.Dir(jail.Filter), 0755); err != nil {
				return err
			}
		}
		if err := file.write(jail.Filter); err != nil {
			return err
		}
	}
	return nil
}
