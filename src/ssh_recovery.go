package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	sshPendingPath = statePath + "/ssh-pending.json"
	sshBootUnit    = "/etc/systemd/system/nwall-ssh-recovery.service"
	sshBootLink    = "/etc/systemd/system/sysinit.target.wants/nwall-ssh-recovery.service"
)

var sshBootService = []byte(`[Unit]
Description=Restore an unconfirmed nwall service change
DefaultDependencies=no
After=local-fs.target
Before=sysinit.target ssh.service ssh.socket nftables.service fail2ban.service

[Service]
Type=oneshot
ExecStart=` + rollbackBinary + ` __ssh-boot-rollback
`)

func bootID() (string, error) {
	out, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	return strings.TrimSpace(string(out)), err
}

// SSH and fail2ban read their trial files from /etc. Keep the rollback
// record across a reboot and restore it before either service starts.
func armSSHBootRecovery(p *pending) error {
	id, err := bootID()
	if err != nil {
		return err
	}
	p.BootID = id
	previous, err := readFile(sshBootUnit)
	if err != nil {
		return err
	}
	if previous.Present && !bytes.Equal(previous.Data, sshBootService) {
		return fmt.Errorf("another unit exists at %s", sshBootUnit)
	}
	if err := os.MkdirAll(filepath.Dir(sshBootLink), 0755); err != nil {
		return err
	}
	if target, err := os.Readlink(sshBootLink); err == nil {
		if target != sshBootUnit {
			return fmt.Errorf("another link exists at %s", sshBootLink)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := atomicFile(sshBootUnit, sshBootService, 0644); err != nil {
		return err
	}
	if err := os.Symlink(sshBootUnit, sshBootLink); err != nil && !errors.Is(err, os.ErrExist) {
		return errors.Join(err, clearSSHBootRecovery())
	}
	if err := syncDir(filepath.Dir(sshBootLink)); err != nil {
		return errors.Join(err, clearSSHBootRecovery())
	}
	return nil
}

func clearSSHBootRecovery() error {
	var result error
	for _, path := range []string{sshBootLink, sshBootUnit} {
		if err := os.Remove(path); err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				result = errors.Join(result, err)
			}
		} else {
			result = errors.Join(result, syncDir(filepath.Dir(path)))
		}
	}
	return result
}

func removeNewDuoSecret(id string) error {
	if id == "" {
		return nil
	}
	if !validDuoID(id) {
		return errors.New("invalid pending Duo credential reference")
	}
	if err := os.Remove(duoConfigPath(id)); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	return syncDir(duoDir)
}

func rollbackSSHAtBoot() error {
	return locked(func() error {
		var p pending
		if err := loadJSON(sshPendingPath, &p); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return clearSSHBootRecovery()
			}
			return err
		}
		if p.SSH == nil && p.Fail2ban == nil || p.BootID == "" {
			return errors.New("invalid service rollback record")
		}
		id, err := bootID()
		if err != nil || id == p.BootID {
			return err
		}
		if p.Committed {
			return finishPending(&p, "confirmed")
		}
		if p.SSHWriting {
			current, err := readSSHFiles()
			if err != nil {
				return err
			}
			if err := writeSSHFiles(p.SSH.Before.Files, current); err != nil {
				return err
			}
			if p.SSH.Before.Socket && p.SSH.ConfirmPort != 0 {
				// PID 1 can have loaded ssh.socket before this unit starts.
				if _, err := run(nil, "systemctl", "daemon-reload"); err != nil {
					return err
				}
			}
			if err := removeNewDuoSecret(p.SSH.NewCredential); err != nil {
				return err
			}
		}
		if p.WritingDisk {
			if err := p.Before.writeChanges(p.After); err != nil {
				return err
			}
		}
		if p.BootChanged {
			if err := setBootEnabled(p.BootBefore); err != nil {
				return err
			}
		}
		if p.Fail2banWriting {
			if err := p.rollbackFail2ban(true); err != nil {
				return err
			}
		}
		return finishPending(&p, "rolled back")
	})
}
