package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const (
	configPath      = "/etc/nftables.conf"
	ipv6Path        = "/etc/sysctl.d/99-nwall-ipv6.conf"
	forwardPath     = "/etc/sysctl.d/99-nwall-forward.conf"
	statePath       = "/etc/nwall"
	historyPath     = statePath + "/history"
	dockerRouterDoc = "https://docs.docker.com/engine/network/packet-filtering-firewalls/#docker-on-a-router"
)

type hostPlatform struct {
	PVEVersion string
}

func checkPlatform() (hostPlatform, error) {
	release, err := os.ReadFile("/etc/os-release")
	if err != nil {
		return hostPlatform{}, err
	}
	debian := false
	for _, line := range strings.Split(string(release), "\n") {
		if value, ok := strings.CutPrefix(line, "ID="); ok {
			debian = strings.Trim(value, "\"'") == "debian"
		}
	}
	if !debian {
		return hostPlatform{}, errors.New("nwall supports Debian only")
	}
	// With no package argument, missing pve-manager is ordinary output.
	// An unreadable package database must not select Debian mode.
	data, err := run(nil, "dpkg-query", "-W", "-f=${binary:Package}\t${db:Status-Status}\t${Version}\n")
	if err != nil {
		return hostPlatform{}, fmt.Errorf("cannot determine nwall mode: %w", err)
	}
	return hostPlatform{PVEVersion: pvePackageVersion(string(data))}, nil
}

func pvePackageVersion(packages string) string {
	for _, line := range strings.Split(packages, "\n") {
		name, details, _ := strings.Cut(line, "\t")
		name, _, _ = strings.Cut(name, ":")
		status, version, _ := strings.Cut(details, "\t")
		if name == "pve-manager" && status == "installed" {
			if version == "" {
				return "unknown"
			}
			return version
		}
	}
	return ""
}

func packageInstalled(name string) bool {
	status, err := run(nil, "dpkg-query", "-W", "-f=${db:Status-Status}", name)
	return err == nil && strings.TrimSpace(string(status)) == "installed"
}

func run(input []byte, name string, args ...string) ([]byte, error) {
	return runTimeout(12*time.Second, input, name, args...)
}

func runTimeout(timeout time.Duration, input []byte, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = "/"
	if input != nil {
		cmd.Stdin = bytes.NewReader(input)
	}
	output, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		return nil, fmt.Errorf("%s timed out", name)
	}
	if err != nil {
		if len(output) != 0 {
			return nil, fmt.Errorf("%s: %s", name, strings.TrimSpace(string(output)))
		}
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return output, nil
}

type nftItem struct {
	Table *nftTable `json:"table"`
	Chain *nftChain `json:"chain"`
	Rule  *nftRule  `json:"rule"`
	Set   *nftSet   `json:"set"`
}

type nftTable struct{ Family, Name string }
type nftChain struct {
	Family, Table, Name, Type, Hook, Policy string
	Priority                                int `json:"prio"`
}
type nftRule struct {
	Family, Table, Chain, Comment string
	Handle                        uint64
	Expr                          []map[string]any
}
type nftSet struct {
	Family, Table, Name string
	Elements            []any `json:"elem"`
}

func nftRules() ([]nftItem, error) {
	data, err := run(nil, "nft", "-j", "list", "ruleset")
	if err != nil {
		return nil, err
	}
	var result struct {
		Items []nftItem `json:"nftables"`
	}
	if err := json.Unmarshal(data, &result); err != nil {
		return nil, err
	}
	return result.Items, nil
}

func nftLiveTable() ([]byte, error) {
	tables, err := run(nil, "nft", "-j", "list", "tables")
	if err != nil {
		return nil, err
	}
	var result struct {
		Items []nftItem `json:"nftables"`
	}
	if err := json.Unmarshal(tables, &result); err != nil {
		return nil, err
	}
	for _, item := range result.Items {
		if item.Table != nil && *item.Table == (nftTable{"inet", "nwall"}) {
			return run(nil, "nft", "-nn", "list", "table", "inet", "nwall")
		}
	}
	return nil, nil
}

func nftReplace(table []byte) error {
	_, err := run(append([]byte(tableReset), table...), "nft", "-f", "-")
	return err
}

func checkRuntimeFirewall(f *firewall, sshPorts []uint16, items []nftItem) error {
	if f == nil {
		return nil
	}
	if err := f.validateWithSSH(sshPorts); err != nil {
		return err
	}
	if f.natEnabled() {
		if err := checkForwardPath(items); err != nil {
			return err
		}
	}
	if len(f.Forwards) == 0 {
		return nil
	}
	docker, err := dockerPublishedPorts(items)
	if err != nil {
		return err
	}
	return f.checkForwardBindings(sshPorts, docker)
}

func checkForwardPath(items []nftItem) error {
	for _, item := range items {
		c := item.Chain
		if c == nil || c.Table == "nwall" && c.Family == "inet" ||
			c.Hook != "forward" || c.Policy != "drop" ||
			(c.Family != "inet" && c.Family != "ip") {
			continue
		}
		detail := fmt.Sprintf("Forwarding stays off because %s %s/%s drops forwarded traffic by default.", c.Family, c.Table, c.Name)
		if c.Family == "ip" && c.Table == "filter" && c.Name == "FORWARD" && dockerIPTables(items) {
			detail = "NAT stays off because Docker's FORWARD policy is DROP."
			detail += "\nConfigure Docker's ip-forward-no-drop option and clear the existing DROP policy. " + dockerRouterDoc
		}
		return errors.New(detail)
	}
	return nil
}

type nftToken struct {
	value      string
	start, end int
	quoted     bool
}

// Tokenize only enough nft syntax to recognize top-level commands, including
// semicolons and comments. A literal inside a quoted string is never a command.
func nftTokens(data []byte) ([]nftToken, error) {
	var tokens []nftToken
	for i := 0; i < len(data); {
		start := i
		switch data[i] {
		case ' ', '\t', '\r':
			i++
			continue
		case '#':
			for i < len(data) && data[i] != '\n' {
				i++
			}
			continue
		case '\\':
			if i+1 < len(data) && data[i+1] == '\n' {
				i += 2
				continue
			}
			return nil, errors.New("unsupported escape outside an nftables string")
		case '\n', ';', '{', '}':
			i++
		case '"':
			i++
			for i < len(data) && data[i] != '"' {
				if data[i] == '\\' {
					i++
				}
				i++
			}
			if i >= len(data) {
				return nil, errors.New("unterminated nftables string")
			}
			i++
			tokens = append(tokens, nftToken{value: string(data[start+1 : i-1]), start: start, end: i, quoted: true})
			continue
		default:
			for i < len(data) && !strings.ContainsRune(" \t\r\n;{}#\"\\", rune(data[i])) {
				i++
			}
		}
		tokens = append(tokens, nftToken{value: string(data[start:i]), start: start, end: i})
	}
	return tokens, nil
}

func sanitizeConfig(data []byte, stripFlush bool) ([]byte, error) {
	return sanitizeIncludes(data, stripFlush, map[string]bool{})
}

func sanitizeIncludes(data []byte, stripFlush bool, includes map[string]bool) ([]byte, error) {
	tokens, err := nftTokens(data)
	if err != nil {
		return nil, err
	}
	var clean []byte
	last, depth := 0, 0
	commandStart := true
	for i, t := range tokens {
		if t.quoted {
			commandStart = false
			continue
		}
		switch t.value {
		case "{":
			depth++
		case "}":
			depth--
		case "\n", ";":
			commandStart = true
			continue
		}
		if i+1 >= len(tokens) {
			commandStart = false
			continue
		}
		next := tokens[i+1]
		switch {
		case commandStart && depth == 0 && t.value == "flush" && !next.quoted && next.value == "ruleset":
			if !stripFlush {
				return nil, errors.New("the boot config would flush the entire nftables ruleset")
			}
			clean = append(clean, data[last:t.start]...)
			last = next.end
			following := i + 2
			if following < len(tokens) && !tokens[following].quoted {
				switch tokens[following].value {
				case "inet", "ip", "ip6", "arp", "bridge", "netdev":
					last = tokens[following].end
					following++
				}
			}
			if following < len(tokens) && !tokens[following].quoted && tokens[following].value == ";" {
				last = tokens[following].end
			}
		case t.value == "include":
			if !next.quoted || strings.Contains(next.value, "\\") {
				return nil, errors.New("cannot verify an unquoted or escaped nftables include")
			}
			pattern := next.value
			if strings.HasPrefix(pattern, "./") || strings.HasPrefix(pattern, "../") {
				pattern = filepath.Join("/", pattern)
			} else if !filepath.IsAbs(pattern) {
				pattern = filepath.Join("/etc", pattern)
			}
			paths, err := filepath.Glob(pattern)
			if err != nil {
				return nil, err
			}
			for _, name := range paths {
				if includes[name] {
					return nil, fmt.Errorf("nested nftables include repeats %s", name)
				}
				includes[name] = true
				included, err := os.ReadFile(name)
				if err != nil {
					return nil, err
				}
				if _, err := sanitizeIncludes(included, false, includes); err != nil {
					return nil, fmt.Errorf("%s: %w", name, err)
				}
				delete(includes, name)
			}
		}
		commandStart = false
	}
	return append(clean, data[last:]...), nil
}

type savedFile struct {
	Present bool
	Mode    fs.FileMode
	Data    []byte
}

func readFile(path string) (savedFile, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return savedFile{}, nil
	}
	if err != nil {
		return savedFile{}, err
	}
	if !info.Mode().IsRegular() {
		return savedFile{}, fmt.Errorf("%s is not a regular file", path)
	}
	data, err := os.ReadFile(path)
	return savedFile{Present: true, Mode: info.Mode().Perm(), Data: data}, err
}

func (f savedFile) write(path string) error {
	if !f.Present {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return syncDir(filepath.Dir(path))
	}
	return atomicFile(path, f.Data, f.Mode)
}

func atomicFile(path string, data []byte, mode fs.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".nwall-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	if err := tmp.Chmod(mode); err != nil {
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	return syncDir(dir)
}

func syncDir(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

func privateDir(path string) error {
	if err := os.Mkdir(path, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !info.IsDir() || info.Mode().Perm() != 0700 || !ok || stat.Uid != 0 {
		return fmt.Errorf("%s must be a root-owned private directory", path)
	}
	return nil
}
