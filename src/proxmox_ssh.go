package main

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

const (
	pveSSHPortReason = "SSH port changes are unavailable. The cluster uses root SSH on port 22."
	pveSSHRootReason = "PermitRootLogin no is unavailable. The cluster needs root SSH keys."
	pveSSHDuoReason  = "Duo for root is unavailable. The cluster needs unattended root SSH."
)

func configuredPVECluster() (bool, error) {
	if _, err := os.Stat(filepath.Join(pveMount, "corosync.conf")); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	// This endpoint reads the nodes configured in corosync.conf, including
	// offline peers.
	var nodes []struct{ Name string }
	if err := getPVE("/cluster/config/nodes", &nodes); err != nil {
		return false, err
	}
	return len(nodes) > 1, nil
}

func guardPVESSHRequest(cluster bool, request sshRequest) error {
	if cluster {
		if request.Port != 0 {
			return errors.New(pveSSHPortReason)
		}
		if request.Duo != nil {
			return errors.New(pveSSHDuoReason)
		}
	}
	return nil
}

func guardPVEChange(m pveMembership, change *sshChange) error {
	if change == nil {
		return nil
	}
	cluster, err := configuredPVECluster()
	if err != nil {
		return err
	}
	if !cluster && (m.Cluster == nil || m.Cluster.Nodes <= 1) {
		return nil
	}
	return verifyPVEClusterSSH(change)
}

func verifyPVEClusterSSH(change *sshChange) error {
	if !slices.Equal(change.Before.Ports, change.After.Ports) {
		return errors.New(pveSSHPortReason)
	}
	text := string(change.After.Files[sshdDropinPath].Data)
	for _, line := range strings.Split(text, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && strings.EqualFold(fields[0], "PermitRootLogin") && strings.EqualFold(fields[1], "no") {
			return errors.New(pveSSHRootReason)
		}
	}
	if change.DuoEnabled {
		return errors.New(pveSSHDuoReason)
	}
	return nil
}
