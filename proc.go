package main

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

type socket struct {
	Protocol, Inode, State string
	Local, Peer            netip.AddrPort
}

func procAddress(s string) (netip.AddrPort, error) {
	address, service, ok := strings.Cut(s, ":")
	if !ok {
		return netip.AddrPort{}, errors.New("missing socket port")
	}
	raw, err := hex.DecodeString(address)
	if err != nil || len(raw) != 4 && len(raw) != 16 {
		return netip.AddrPort{}, errors.New("invalid socket address")
	}
	for i := 0; i < len(raw); i += 4 {
		binary.BigEndian.PutUint32(raw[i:i+4], binary.NativeEndian.Uint32(raw[i:i+4]))
	}
	addr, _ := netip.AddrFromSlice(raw)
	p, err := strconv.ParseUint(service, 16, 16)
	return netip.AddrPortFrom(addr.Unmap(), uint16(p)), err
}

func procSockets(protocol string) ([]socket, error) {
	var sockets []socket
	for _, suffix := range []string{"", "6"} {
		data, err := os.ReadFile("/proc/net/" + protocol + suffix)
		if suffix == "6" && errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		for _, line := range strings.Split(string(data), "\n")[1:] {
			fields := strings.Fields(line)
			if len(fields) < 10 || fields[9] == "0" {
				continue
			}
			local, err := procAddress(fields[1])
			if err != nil {
				return nil, err
			}
			peer, err := procAddress(fields[2])
			if err != nil {
				return nil, err
			}
			sockets = append(sockets, socket{protocol, fields[9], fields[3], local, peer})
		}
	}
	return sockets, nil
}

func (s socket) listening() bool {
	return s.Local.Port() != 0 && (s.Protocol == "tcp" && s.State == "0A" ||
		s.Protocol == "udp" && s.State == "07")
}

type process struct {
	PID, PPID int
	Name      string
	Started   uint64
}

func readProcess(pid int) (process, error) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return process{}, err
	}
	start, end := strings.IndexByte(string(data), '('), strings.LastIndexByte(string(data), ')')
	if start < 0 || end <= start {
		return process{}, errors.New("malformed process stat")
	}
	fields := strings.Fields(string(data[end+1:]))
	if len(fields) <= 19 {
		return process{}, errors.New("incomplete process stat")
	}
	parent, err := strconv.Atoi(fields[1])
	if err != nil {
		return process{}, err
	}
	ticks, err := strconv.ParseUint(fields[19], 10, 64)
	return process{pid, parent, string(data[start+1 : end]), ticks}, err
}

func socketFDs(pid int) []string {
	base := fmt.Sprintf("/proc/%d/fd", pid)
	entries, err := os.ReadDir(base)
	if err != nil {
		return nil
	}
	var inodes []string
	for _, entry := range entries {
		target, err := os.Readlink(filepath.Join(base, entry.Name()))
		if err != nil {
			continue
		}
		if inode := socketInode(target); inode != "" {
			inodes = append(inodes, inode)
		}
	}
	return inodes
}

func socketInode(link string) string {
	inode, ok := strings.CutPrefix(link, "socket:[")
	if !ok {
		return ""
	}
	inode, _ = strings.CutSuffix(inode, "]")
	return inode
}

func resolveOwners(inodes map[string]bool) map[string][]string {
	owners := make(map[string][]string)
	entries, _ := os.ReadDir("/proc")
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}
		for _, inode := range socketFDs(pid) {
			if !inodes[inode] {
				continue
			}
			p, err := readProcess(pid)
			if err != nil {
				continue
			}
			label := fmt.Sprintf("%s (%d)", terminalText(p.Name), pid)
			owners[inode] = append(owners[inode], label)
		}
	}
	return owners
}

type sshSession struct {
	Local, Peer netip.AddrPort
	Inode       string
	Started     uint64
}

type loginSession struct {
	ssh    *sshSession
	remote bool
}

func activeLogin() (loginSession, error) {
	return loginAfterProcessCheck(activeSSH())
}

func loginAfterProcessCheck(ssh *sshSession, err error) (loginSession, error) {
	if ssh != nil || err != nil {
		return loginSession{ssh: ssh, remote: ssh != nil}, err
	}
	// A multiplexer can hide the sshd ancestor but retain the login scope.
	out, err := run(nil, "loginctl", "show-session", "self", "--property=Remote", "--value")
	return loginSession{remote: err == nil && strings.TrimSpace(string(out)) == "yes"}, nil
}

func (s sshSession) inputMatch() string {
	return fmt.Sprintf("%s saddr %s %s daddr %s tcp sport %d tcp dport %d",
		addressFamily(s.Peer.Addr()), s.Peer.Addr(),
		addressFamily(s.Local.Addr()), s.Local.Addr(),
		s.Peer.Port(), s.Local.Port())
}

func (s sshSession) same(other sshSession) bool {
	return s.Inode == other.Inode || s.Local == other.Local && s.Peer == other.Peer
}

func sshProcessName(name string) bool {
	return name == "sshd" || name == "sshd-session" || name == "sshd-auth"
}

func sshExecutable(link string) bool {
	switch strings.TrimSuffix(link, " (deleted)") {
	case "/usr/sbin/sshd", "/usr/lib/openssh/sshd-session", "/usr/lib/openssh/sshd-auth":
		return true
	}
	return false
}

type sshProcess struct {
	started uint64
	stdin   string
	inodes  []string
}

func activeSSH() (*sshSession, error) {
	var sshd []sshProcess
	for pid := os.Getppid(); pid > 1; {
		p, err := readProcess(pid)
		if err != nil {
			return nil, err
		}
		if sshProcessName(p.Name) {
			exe, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
			if err != nil {
				return nil, fmt.Errorf("cannot verify the parent SSH process: %w", err)
			}
			// Task comm is writable by its owner. Only trust the Debian executable.
			if sshExecutable(exe) {
				link, _ := os.Readlink(fmt.Sprintf("/proc/%d/fd/0", pid))
				sshd = append(sshd, sshProcess{p.Started, socketInode(link), socketFDs(pid)})
			}
		}
		pid = p.PPID
	}
	if len(sshd) == 0 {
		return nil, nil
	}
	sockets, err := procSockets("tcp")
	if err != nil {
		return nil, err
	}
	session, err := selectSSHTransport(sshd, sockets, nil)
	if errors.Is(err, errAmbiguousSSH) {
		if ports, portErr := sshListeningPorts(); portErr == nil {
			return selectSSHTransport(sshd, sockets, ports)
		}
	}
	return session, err
}

var errAmbiguousSSH = errors.New("multiple established sockets match the parent SSH transport")

func selectSSHTransport(sshd []sshProcess, sockets []socket, listenPorts []uint16) (*sshSession, error) {
	established := make(map[string]socket)
	for _, s := range sockets {
		if s.State == "01" {
			established[s.Inode] = s
		}
	}
	// OpenSSH passes the accepted socket to sshd-session on stdin. The
	// unprivileged session process can hold additional TCP tunnel sockets.
	transport := ""
	for _, p := range sshd {
		if _, ok := established[p.stdin]; ok {
			if transport != "" && transport != p.stdin {
				return nil, errors.New("the parent SSH processes disagree on their transport")
			}
			transport = p.stdin
		}
	}
	if transport == "" {
		// Older sshd setups may no longer hold the transport on stdin.
		// The privileged monitor still shares it with the session process.
		var shared map[string]bool
		for _, p := range sshd {
			owned := make(map[string]bool)
			for _, inode := range p.inodes {
				if _, ok := established[inode]; ok {
					owned[inode] = true
				}
			}
			if len(owned) == 0 {
				continue
			}
			if shared == nil {
				shared = owned
				continue
			}
			for inode := range shared {
				if !owned[inode] {
					delete(shared, inode)
				}
			}
		}
		if len(shared) > 1 {
			for inode := range shared {
				if slices.Contains(listenPorts, established[inode].Local.Port()) {
					if transport != "" {
						return nil, errAmbiguousSSH
					}
					transport = inode
				}
			}
			if transport == "" {
				return nil, errAmbiguousSSH
			}
		} else if len(shared) == 0 {
			return nil, errors.New("the parent SSH transport could not be verified")
		} else {
			for inode := range shared {
				transport = inode
			}
		}
	}
	s := established[transport]
	started := ^uint64(0)
	for _, p := range sshd {
		if p.stdin == transport || slices.Contains(p.inodes, transport) {
			started = min(started, p.started)
		}
	}
	return &sshSession{s.Local, s.Peer, transport, started}, nil
}

func kernelClockFrequency() (float64, error) {
	ticks, err := run(nil, "/usr/bin/getconf", "CLK_TCK")
	if err != nil {
		return 0, err
	}
	hz, err := strconv.ParseFloat(strings.TrimSpace(string(ticks)), 64)
	if err != nil || hz < 1 {
		return 0, errors.New("cannot read kernel clock ticks")
	}
	return hz, nil
}

func uptimeTicks() (uint64, error) {
	hz, err := kernelClockFrequency()
	if err != nil {
		return 0, err
	}
	raw, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0, err
	}
	seconds, _, _ := strings.Cut(string(raw), " ")
	secondsSinceBoot, err := strconv.ParseFloat(seconds, 64)
	return uint64(secondsSinceBoot*hz + hz/100 + 1), err
}

func sudoUser() string {
	if uid := os.Getenv("SUDO_UID"); os.Geteuid() == 0 && uid != "" {
		if u, err := user.LookupId(uid); err == nil && u.Uid != "0" && u.Username == os.Getenv("SUDO_USER") {
			return u.Username
		}
	}
	return ""
}

func realUser() string {
	if name := sudoUser(); name != "" {
		return name
	}
	if u, err := user.LookupId(strconv.Itoa(os.Getuid())); err == nil {
		return u.Username
	}
	return strconv.Itoa(os.Getuid())
}

func detectedSSHPort(peer *sshSession) uint16 {
	if peer != nil {
		return peer.Local.Port()
	}
	data, err := run(nil, "/usr/sbin/sshd", "-T")
	if err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			if value, ok := strings.CutPrefix(line, "port "); ok {
				if p, err := parsePort(value); err == nil {
					return p.Number
				}
			}
		}
	}
	return 22
}

func sshListeningPorts() ([]uint16, error) {
	return sshPortsFromProc(true)
}

func sshPortsFromProc(includeTransports bool) ([]uint16, error) {
	sockets, err := procSockets("tcp")
	if err != nil {
		return nil, err
	}
	listeners, established := map[string]uint16{}, map[string]uint16{}
	for _, s := range sockets {
		switch {
		case s.listening():
			listeners[s.Inode] = s.Local.Port()
		case includeTransports && s.State == "01":
			established[s.Inode] = s.Local.Port()
		}
	}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, err
	}
	var ports []uint16
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}
		name, err := os.ReadFile(filepath.Join("/proc", entry.Name(), "comm"))
		if err != nil || !sshProcessName(strings.TrimSpace(string(name))) {
			continue
		}
		exe, err := os.Readlink(filepath.Join("/proc", entry.Name(), "exe"))
		if err != nil || !sshExecutable(exe) {
			continue
		}
		for _, inode := range socketFDs(pid) {
			if p := listeners[inode]; p != 0 {
				ports = append(ports, p)
			}
		}
		// A connection can outlive a restarted or socket-activated listener.
		link, _ := os.Readlink(filepath.Join("/proc", entry.Name(), "fd", "0"))
		if p := established[socketInode(link)]; p != 0 {
			ports = append(ports, p)
		}
	}
	// ssh.socket can own the actual listening socket before sshd starts.
	if out, err := run(nil, "systemctl", "show", "-p", "ActiveState", "-p", "Listen", "ssh.socket"); err == nil {
		ports = append(ports, socketActivatedSSHPorts(string(out), listeners)...)
	}
	slices.Sort(ports)
	return slices.Compact(ports), nil
}

func protectingSSHPorts(admin *sshSession) ([]uint16, error) {
	ports, err := sshListeningPorts()
	if err == nil && admin != nil {
		ports = append(ports, admin.Local.Port())
	}
	return ports, err
}

func socketActivatedSSHPorts(data string, listeners map[string]uint16) []uint16 {
	var active bool
	var sockets []string
	for _, line := range strings.Split(data, "\n") {
		key, value, _ := strings.Cut(line, "=")
		switch key {
		case "ActiveState":
			active = value == "active"
		case "Listen":
			sockets = append(sockets, strings.Fields(value)...)
		}
	}
	if !active {
		return nil
	}
	var ports []uint16
	listening := slices.Collect(maps.Values(listeners))
	for i := 1; i < len(sockets); i++ {
		if sockets[i] != "(Stream)" {
			continue
		}
		_, value, err := net.SplitHostPort(sockets[i-1])
		if err != nil {
			continue
		}
		p, err := parsePort(value)
		if err == nil && slices.Contains(listening, p.Number) {
			ports = append(ports, p.Number)
		}
	}
	return ports
}

func interfaceExists(name string) bool {
	_, err := net.InterfaceByName(name)
	return err == nil
}
