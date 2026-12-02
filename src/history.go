package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

var managedPaths = []string{configPath, ipv6Path, forwardPath}
var historyPaths = append(slices.Clone(managedPaths), fail2banPath, pveFilter, pbsFilter)

type files map[string]savedFile

func currentFiles() (files, error) {
	out := make(files, len(historyPaths))
	for _, path := range historyPaths {
		file, err := readFile(path)
		if err != nil {
			return nil, err
		}
		out[path] = file
	}
	return out, nil
}

func (f files) writeChanges(other files) error {
	var result error
	// The boot firewall is published after the sysctl files.
	for i := len(managedPaths) - 1; i >= 0; i-- {
		path := managedPaths[i]
		a, b := f[path], other[path]
		if a.Present == b.Present && a.Mode == b.Mode && string(a.Data) == string(b.Data) {
			continue
		}
		result = errors.Join(result, a.write(path))
	}
	return result
}

type historyEntry struct {
	ID, User, Summary, Status string
	Time                      time.Time
	BootEnabled               *bool
	Tuning                    tuning
	Files                     files            `json:"-"`
	SSH                       *sshSnapshot     `json:",omitempty"`
	Fail2ban                  *fail2banService `json:",omitempty"`
	PVE                       bool             `json:",omitempty"`
	Changes                   []string         `json:",omitempty"`
	ProxmoxFilters            bool             `json:",omitempty"`
}

func writePVEHistory(id, stage string, snapshot pveFiles) error {
	dir := filepath.Join(historyPath, id, stage)
	if err := privateDir(dir); err != nil {
		return err
	}
	for _, scope := range []pveScope{pveCluster, pveNode} {
		f := snapshot.Files[scope]
		// Archive only. Proxmox mutations use pvesh.
		if err := f.write(filepath.Join(dir, filepath.Base(scope.file(snapshot.Node)))); err != nil {
			return err
		}
	}
	return syncDir(dir)
}

func saveJSON(path string, value any) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	return atomicFile(path, append(data, '\n'), 0600)
}

func loadJSON(path string, value any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, value)
}

func writeHistory(entry historyEntry) error {
	if err := privateDir(statePath); err != nil {
		return err
	}
	if err := privateDir(historyPath); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(historyPath, ".version-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	_, pveKnown := entry.Files[pveFilter]
	_, pbsKnown := entry.Files[pbsFilter]
	entry.ProxmoxFilters = pveKnown && pbsKnown
	for _, path := range historyPaths {
		f := entry.Files[path]
		if f.Present {
			if err := f.write(filepath.Join(tmp, filepath.Base(path))); err != nil {
				return err
			}
		}
	}
	if err := saveJSON(filepath.Join(tmp, "record.json"), entry); err != nil {
		return err
	}
	if err := os.Rename(tmp, filepath.Join(historyPath, entry.ID)); err != nil {
		return err
	}
	return syncDir(historyPath)
}

func keepOriginal(before files, kernel tuning) (historyEntry, error) {
	entry, err := readHistory("original")
	if !errors.Is(err, os.ErrNotExist) {
		return entry, err
	}
	if kernel == nil {
		kernel, err = readTuning()
		if err != nil {
			return entry, err
		}
	}
	enabled, err := bootEnabled()
	if err != nil {
		return entry, err
	}
	entry = historyEntry{ID: "original", User: realUser(), Summary: "Untouched original",
		Status: "original", Time: time.Now().UTC(), BootEnabled: &enabled, Tuning: kernel, Files: before}
	if service, err := readFail2banService(); err == nil {
		entry.Fail2ban = &service
	}
	return entry, writeHistory(entry)
}

func updateHistory(id, status string) error {
	path := filepath.Join(historyPath, id, "record.json")
	var entry historyEntry
	if err := loadJSON(path, &entry); err != nil {
		return err
	}
	entry.Status = status
	return saveJSON(path, entry)
}

func readHistory(id string) (historyEntry, error) {
	var entry historyEntry
	if id != "original" {
		if _, err := time.Parse(versionTime, id); err != nil {
			return entry, fmt.Errorf("invalid history version %q", id)
		}
	}
	dir := filepath.Join(historyPath, id)
	if err := loadJSON(filepath.Join(dir, "record.json"), &entry); err != nil {
		return entry, err
	}
	entry.Files = make(files, len(historyPaths))
	for _, path := range historyPaths {
		if !entry.ProxmoxFilters && (path == pveFilter || path == pbsFilter) {
			continue
		}
		f, err := readFile(filepath.Join(dir, filepath.Base(path)))
		if err != nil {
			return entry, err
		}
		entry.Files[path] = f
	}
	return entry, nil
}

func historyList() ([]historyEntry, error) {
	dirs, err := os.ReadDir(historyPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var entries []historyEntry
	for _, dir := range dirs {
		if !dir.IsDir() || strings.HasPrefix(dir.Name(), ".") {
			continue
		}
		var entry historyEntry
		if err := loadJSON(filepath.Join(historyPath, dir.Name(), "record.json"), &entry); err != nil {
			return nil, err
		}
		entries = append(entries, entry)
	}
	slices.SortFunc(entries, func(a, b historyEntry) int { return b.Time.Compare(a.Time) })
	return entries, nil
}
