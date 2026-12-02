package main

import (
	"errors"
	"os"
)

const (
	pvePendingPath = statePath + "/pve-pending.json"
	pveBootUnit    = "/etc/systemd/system/nwall-pve-recovery.service"
	pveBootLink    = "/etc/systemd/system/multi-user.target.wants/nwall-pve-recovery.service"
)

var pveBootService = []byte(`[Unit]
Description=Restore an unconfirmed nwall Proxmox firewall change
Wants=pve-cluster.service
After=pve-cluster.service
StartLimitIntervalSec=0

[Service]
Type=oneshot
Restart=on-failure
RestartSec=10s
ExecStart=` + rollbackBinary + ` __pve-boot-rollback
`)

func armPVEBootRecovery(p *pending) error {
	id, err := bootID()
	if err != nil {
		return err
	}
	p.BootID = id
	return writeRecoveryUnit(pveBootUnit, pveBootLink, pveBootService)
}

func clearPVEBootRecovery() error {
	return removeRecoveryUnit(pveBootUnit, pveBootLink)
}

func rollbackPVEAtBoot() error {
	return locked(func() error {
		var p pending
		if err := loadJSON(pvePendingPath, &p); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return clearPVEBootRecovery()
			}
			return err
		}
		if p.PVE == nil || !p.PVEHost || !p.KeepFirewall || p.BootID == "" {
			return errors.New("invalid Proxmox rollback record")
		}
		id, err := bootID()
		if err != nil || id == p.BootID {
			return err
		}
		return rollbackLocked(&p)
	})
}
