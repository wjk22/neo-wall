package main

import (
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
	ipv6Forward  = "/forwarding"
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
		ipv6Conf: {ipv6Disable, ipv6Forward},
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

func setIPv6Forward(target tuning, value string) {
	if value == "" {
		return
	}
	for name := range target {
		if strings.HasPrefix(name, ipv6Conf) && strings.HasSuffix(name, ipv6Forward) {
			target[name] = value
		}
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
		value := target[name]
		if value != "0" && value != "1" ||
			filepath.Clean(name) != name || filepath.IsAbs(name) ||
			!(name == ipForward || strings.HasPrefix(name, ipv4Conf) || strings.HasPrefix(name, ipv6Conf)) {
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
		aggregateIPv6 := strings.HasPrefix(name, ipv6Conf) &&
			(current[ipv6Conf+"all"+ipv6Disable] != target[ipv6Conf+"all"+ipv6Disable] && strings.HasSuffix(name, ipv6Disable) ||
				current[ipv6Conf+"all"+ipv6Forward] != target[ipv6Conf+"all"+ipv6Forward] && strings.HasSuffix(name, ipv6Forward))
		if oldValue != newValue || aggregateIPv4 || aggregateIPv6 {
			prev[name], next[name] = oldValue, newValue
		}
	}
	return prev, next
}
