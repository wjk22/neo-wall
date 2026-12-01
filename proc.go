package main

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/user"
	"path/filepath"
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
		if inode, ok := strings.CutPrefix(target, "socket:["); ok {
			inodes = append(inodes, strings.TrimSuffix(inode, "]"))
		}
	}
	return inodes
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

func (s sshSession) inputMatch() string {
	return fmt.Sprintf("%s saddr %s %s daddr %s tcp sport %d tcp dport %d",
		addressFamily(s.Peer.Addr()), s.Peer.Addr(),
		addressFamily(s.Local.Addr()), s.Local.Addr(),
		s.Peer.Port(), s.Local.Port())
}

func (s sshSession) same(other sshSession) bool {
	return s.Inode == other.Inode || s.Local == other.Local && s.Peer == other.Peer
}

func activeSSH() (*sshSession, error) {
	var sshd []process
	for pid := os.Getppid(); pid > 1; {
		p, err := readProcess(pid)
		if err != nil {
			return nil, err
		}
		if p.Name == "sshd" || p.Name == "sshd-session" || p.Name == "sshd-auth" {
			exe, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
			switch exe {
			case "/usr/sbin/sshd", "/usr/lib/openssh/sshd-session", "/usr/lib/openssh/sshd-auth":
				sshd = append(sshd, p)
			default:
				// Task comm is writable by its owner. Only trust the Debian executable.
				if err != nil {
					return nil, fmt.Errorf("cannot verify the parent SSH process: %w", err)
				}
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
	established := make(map[string]socket)
	for _, s := range sockets {
		if s.State == "01" {
			established[s.Inode] = s
		}
	}
	var found *sshSession
	for _, p := range sshd {
		for _, inode := range socketFDs(p.PID) {
			s, ok := established[inode]
			if !ok {
				continue
			}
			session := sshSession{s.Local, s.Peer, inode, p.Started}
			if found != nil && !found.same(session) {
				return nil, errors.New("multiple established sockets belong to the parent SSH process")
			}
			if found == nil || session.Started < found.Started {
				found = &session
			}
		}
	}
	if found == nil {
		return nil, errors.New("an SSH parent was found but its connection could not be verified")
	}
	return found, nil
}

func uptimeTicks() (uint64, error) {
	ticks, err := run(nil, "getconf", "CLK_TCK")
	if err != nil {
		return 0, err
	}
	hz, err := strconv.ParseFloat(strings.TrimSpace(string(ticks)), 64)
	if err != nil || hz < 1 {
		return 0, errors.New("cannot read kernel clock ticks")
	}
	raw, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0, err
	}
	seconds, _, _ := strings.Cut(string(raw), " ")
	secondsSinceBoot, err := strconv.ParseFloat(seconds, 64)
	return uint64(secondsSinceBoot*hz + hz/100 + 1), err
}

func realUser() string {
	if uid := os.Getenv("SUDO_UID"); os.Geteuid() == 0 && uid != "" {
		if u, err := user.LookupId(uid); err == nil && u.Username == os.Getenv("SUDO_USER") {
			return u.Username
		}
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

func interfaceExists(name string) bool {
	_, err := net.InterfaceByName(name)
	return err == nil
}
