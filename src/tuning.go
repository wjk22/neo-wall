package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

const (
	sysctlRoot   = "/proc/sys/"
	ipForward    = "net/ipv4/ip_forward"
	ipv4Conf     = "net/ipv4/conf/"
	ipv6Conf     = "net/ipv6/conf/"
	ipv6Disable  = "/disable_ipv6"
	ipv6Disabled = "net.ipv6.conf.all.disable_ipv6 = 1\n" +
		"net.ipv6.conf.default.disable_ipv6 = 1\n" +
		"net.ipv6.conf.lo.disable_ipv6 = 0\n"
)

type tuning map[string]string

func readTuning() (tuning, error) {
	values := make(tuning)
	read := func(name string) error {
		value, err := os.ReadFile(sysctlRoot + name)
		if err == nil {
			values[name] = strings.TrimSpace(string(value))
		}
		return err
	}
	if err := read(ipForward); err != nil {
		return nil, err
	}
	for root, suffixes := range map[string][]string{
		ipv4Conf: {"/forwarding", "/accept_redirects"},
		ipv6Conf: {ipv6Disable},
	} {
		entries, err := os.ReadDir(sysctlRoot + root)
		if errors.Is(err, os.ErrNotExist) && root == ipv6Conf {
			continue
		}
		if err != nil {
			return nil, err
		}
		for _, nic := range entries {
			for _, suffix := range suffixes {
				if err := read(root + nic.Name() + suffix); err != nil && !errors.Is(err, os.ErrNotExist) {
					return nil, err
				}
			}
		}
	}
	return values, nil
}

func setIPv6(target tuning, disabled bool) {
	for name := range target {
		if strings.HasPrefix(name, ipv6Conf) && strings.HasSuffix(name, ipv6Disable) {
			target[name] = "0"
			if disabled && name != ipv6Conf+"lo"+ipv6Disable {
				target[name] = "1"
			}
		}
	}
}

func setIPv4Forward(target tuning, value string) {
	if value == "" || target[ipForward] == value {
		return
	}
	target[ipForward] = value
	for name := range target {
		if strings.HasPrefix(name, ipv4Conf) && strings.HasSuffix(name, "/forwarding") {
			target[name] = value
		}
	}
	target[ipv4Conf+"all/accept_redirects"] = "0"
	if value == "0" {
		target[ipv4Conf+"all/accept_redirects"] = "1"
	}
}

func writeTuning(target tuning) error {
	// The aggregate values must precede the interface values they affect.
	keys := slices.SortedFunc(maps.Keys(target), func(a, b string) int {
		if order := tuningOrder(a) - tuningOrder(b); order != 0 {
			return order
		}
		return strings.Compare(a, b)
	})
	var result error
	for _, name := range keys {
		// An in-flight rollback from 0.1.2 may still contain these keys.
		if ipv6ForwardingKey(name) {
			continue
		}
		value := target[name]
		if value != "0" && value != "1" ||
			filepath.Clean(name) != name || filepath.IsAbs(name) ||
			!(name == ipForward || strings.HasPrefix(name, ipv4Conf) || ipv6DisableKey(name)) {
			result = errors.Join(result, fmt.Errorf("invalid stored kernel setting %s", name))
			continue
		}
		path := sysctlRoot + name
		current, err := os.ReadFile(path)
		if errors.Is(err, os.ErrNotExist) && name != ipForward {
			continue // The interface went away.
		}
		if err == nil && strings.TrimSpace(string(current)) != value {
			err = os.WriteFile(path, []byte(value+"\n"), 0)
		}
		if err != nil {
			result = errors.Join(result, err)
		}
	}
	return result
}

func tuningOrder(name string) int {
	switch {
	case name == ipForward:
		return 0
	case strings.HasPrefix(name, ipv6Conf+"all/"):
		return 1
	case strings.HasPrefix(name, ipv6Conf+"default/"):
		return 2
	default:
		return 3
	}
}

// Ensure rollback restores values on interfaces affected by a write to an
// aggregate sysctl, even when their snapshot and planned values are equal.
func tuningChanges(current, target tuning) (tuning, tuning) {
	prev, next := tuning{}, tuning{}
	for name, newValue := range target {
		oldValue, ok := current[name]
		if !ok {
			continue
		}
		aggregateIPv4 := current[ipForward] != target[ipForward] && strings.HasPrefix(name, ipv4Conf)
		aggregateIPv6 := ipv6DisableKey(name) &&
			current[ipv6Conf+"all"+ipv6Disable] != target[ipv6Conf+"all"+ipv6Disable]
		if oldValue != newValue || aggregateIPv4 || aggregateIPv6 {
			prev[name], next[name] = oldValue, newValue
		}
	}
	return prev, next
}

func ipv6DisableKey(name string) bool {
	return strings.HasPrefix(name, ipv6Conf) && strings.HasSuffix(name, ipv6Disable)
}

func ipv6ForwardingKey(name string) bool {
	return strings.HasPrefix(name, ipv6Conf) && strings.HasSuffix(name, "/forwarding")
}

func ipv6Disabling(current, target tuning) bool {
	for name, value := range target {
		if ipv6DisableKey(name) && name != ipv6Conf+"default"+ipv6Disable && value == "1" && current[name] != "1" {
			return true
		}
	}
	return false
}

func checkIPv6Off() error {
	data, err := run(nil, "ip", "-j", "-6", "address", "show", "scope", "global")
	if err != nil {
		return fmt.Errorf("cannot check for static global IPv6 addresses: %w", err)
	}
	return checkStaticIPv6(data)
}

func checkStaticIPv6(data []byte) error {
	var interfaces []struct {
		Name      string `json:"ifname"`
		Addresses []struct {
			Family, Local, Scope string
			Dynamic              bool
			PrefixLen            int
		} `json:"addr_info"`
	}
	if err := json.Unmarshal(data, &interfaces); err != nil {
		return fmt.Errorf("cannot read IPv6 address configuration: %w", err)
	}
	var addresses []string
	for _, nic := range interfaces {
		for _, addr := range nic.Addresses {
			if addr.Family == "inet6" && addr.Scope == "global" && !addr.Dynamic {
				addresses = append(addresses, fmt.Sprintf("%s %s/%d", nic.Name, addr.Local, addr.PrefixLen))
			}
		}
	}
	if len(addresses) > 0 {
		return fmt.Errorf("IPv6 stays on because rollback cannot restore these static global addresses: %s", strings.Join(addresses, ", "))
	}
	return nil
}

func withoutIPv6Forwarding(file savedFile) savedFile {
	var filtered strings.Builder
	for _, line := range strings.SplitAfter(string(file.Data), "\n") {
		key, _, _ := strings.Cut(line, "=")
		key = strings.TrimPrefix(strings.TrimSpace(key), "-")
		key = strings.ReplaceAll(key, ".", "/")
		if ipv6ForwardingKey(key) {
			continue
		}
		filtered.WriteString(line)
	}
	file.Data = []byte(filtered.String())
	if len(file.Data) == 0 {
		return savedFile{}
	}
	return file
}
