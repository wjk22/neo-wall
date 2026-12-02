package main

// Read-only collectors for the Status tab, the card routes and the live
// connections in Ports. They read /etc/os-release, /proc and netlink dumps;
// nothing here writes anything or opens a network connection.

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

type systemInfo struct {
	Host, Debian, Kernel, Uptime string
}

func inspectSystem() systemInfo {
	var s systemInfo
	host, _ := os.Hostname()
	s.Host = terminalText(host)
	if release, err := os.ReadFile("/etc/os-release"); err == nil {
		for _, line := range strings.Split(string(release), "\n") {
			if value, ok := strings.CutPrefix(line, "PRETTY_NAME="); ok {
				s.Debian = terminalText(strings.Trim(value, "\"'"))
			}
		}
	}
	if kernel, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		s.Kernel = terminalText(strings.TrimSpace(string(kernel)))
	}
	if raw, err := os.ReadFile("/proc/uptime"); err == nil {
		seconds, _, _ := strings.Cut(string(raw), " ")
		if value, err := strconv.ParseFloat(seconds, 64); err == nil {
			s.Uptime = uptimeText(time.Duration(value) * time.Second)
		}
	}
	return s
}

func uptimeText(d time.Duration) string {
	days, hours, minutes := int(d.Hours())/24, int(d.Hours())%24, int(d.Minutes())%60
	switch {
	case days > 0:
		return fmt.Sprintf("%d d %d h", days, hours)
	case hours > 0:
		return fmt.Sprintf("%d h %d min", hours, minutes)
	}
	return fmt.Sprintf("%d min", minutes)
}

// Netlink

type netLink struct {
	Index    int
	Name     string
	Kind     string
	Up, PPP  bool
	Loopback bool
}

type netRoute struct {
	Family   string // "IPv4" or "IPv6"
	DstLen   int
	Dst      netip.Addr
	Gateway  netip.Addr
	Index    int
	Protocol uint8
	Metric   uint32
	Table    uint32
}

type netState struct {
	Links  []netLink
	Routes []netRoute
	Tables map[uint32]bool // tables a policy rule sends traffic to
}

type nlAttr struct {
	kind uint16
	data []byte
}

func nlAttrs(b []byte) []nlAttr {
	var out []nlAttr
	for len(b) >= 4 {
		size := int(binary.NativeEndian.Uint16(b[0:2]))
		if size < 4 || size > len(b) {
			break
		}
		out = append(out, nlAttr{binary.NativeEndian.Uint16(b[2:4]) & 0x3fff, b[4:size]})
		b = b[min(len(b), (size+3)&^3):]
	}
	return out
}

func nlDump(request, family int) ([]syscall.NetlinkMessage, error) {
	data, err := syscall.NetlinkRIB(request, family)
	if err != nil {
		return nil, err
	}
	return syscall.ParseNetlinkMessage(data)
}

func readNetState() (netState, error) {
	state := netState{Tables: map[uint32]bool{unix.RT_TABLE_MAIN: true}}
	links, err := nlDump(unix.RTM_GETLINK, unix.AF_UNSPEC)
	if err != nil {
		return state, err
	}
	for _, m := range links {
		if m.Header.Type != unix.RTM_NEWLINK || len(m.Data) < unix.SizeofIfInfomsg {
			continue
		}
		flags := binary.NativeEndian.Uint32(m.Data[8:12])
		l := netLink{Index: int(int32(binary.NativeEndian.Uint32(m.Data[4:8]))), Up: flags&unix.IFF_UP != 0,
			PPP: binary.NativeEndian.Uint16(m.Data[2:4]) == unix.ARPHRD_PPP, Loopback: flags&unix.IFF_LOOPBACK != 0}
		for _, a := range nlAttrs(m.Data[unix.SizeofIfInfomsg:]) {
			switch a.kind {
			case unix.IFLA_IFNAME:
				l.Name = terminalText(strings.TrimRight(string(a.data), "\x00"))
			case unix.IFLA_LINKINFO:
				for _, info := range nlAttrs(a.data) {
					if info.kind == unix.IFLA_INFO_KIND {
						l.Kind = strings.TrimRight(string(info.data), "\x00")
					}
				}
			}
		}
		state.Links = append(state.Links, l)
	}
	for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
		name := "IPv4"
		if family == unix.AF_INET6 {
			name = "IPv6"
		}
		routes, err := nlDump(unix.RTM_GETROUTE, family)
		if err != nil {
			return state, err
		}
		for _, m := range routes {
			if r, ok := parseRoute(m, name); ok {
				state.Routes = append(state.Routes, r)
			}
		}
		rules, err := nlDump(unix.RTM_GETRULE, family)
		if err != nil {
			return state, err
		}
		for _, m := range rules {
			if m.Header.Type != unix.RTM_NEWRULE || len(m.Data) < 12 || m.Data[7] != unix.FR_ACT_TO_TBL {
				continue
			}
			table := uint32(m.Data[4])
			for _, a := range nlAttrs(m.Data[12:]) {
				if a.kind == unix.FRA_TABLE && len(a.data) >= 4 {
					table = binary.NativeEndian.Uint32(a.data)
				}
			}
			state.Tables[table] = true
		}
	}
	return state, nil
}

func parseRoute(m syscall.NetlinkMessage, family string) (netRoute, bool) {
	if m.Header.Type != unix.RTM_NEWROUTE || len(m.Data) < unix.SizeofRtMsg || m.Data[7] != unix.RTN_UNICAST {
		return netRoute{}, false
	}
	r := netRoute{Family: family, DstLen: int(m.Data[1]), Table: uint32(m.Data[4]), Protocol: m.Data[5]}
	addr := func(b []byte) netip.Addr {
		a, _ := netip.AddrFromSlice(b)
		return a.Unmap()
	}
	for _, a := range nlAttrs(m.Data[unix.SizeofRtMsg:]) {
		switch {
		case a.kind == unix.RTA_DST:
			r.Dst = addr(a.data)
		case a.kind == unix.RTA_GATEWAY:
			r.Gateway = addr(a.data)
		case a.kind == unix.RTA_OIF && len(a.data) >= 4:
			r.Index = int(int32(binary.NativeEndian.Uint32(a.data)))
		case a.kind == unix.RTA_PRIORITY && len(a.data) >= 4:
			r.Metric = binary.NativeEndian.Uint32(a.data)
		case a.kind == unix.RTA_TABLE && len(a.data) >= 4:
			r.Table = binary.NativeEndian.Uint32(a.data)
		case a.kind == unix.RTA_MULTIPATH && len(a.data) >= 8 && r.Index == 0:
			// The first next hop stands for the route.
			r.Index = int(int32(binary.NativeEndian.Uint32(a.data[4:8])))
			size := int(binary.NativeEndian.Uint16(a.data[0:2]))
			if size > 8 && size <= len(a.data) {
				for _, hop := range nlAttrs(a.data[8:size]) {
					if hop.kind == unix.RTA_GATEWAY {
						r.Gateway = addr(hop.data)
					}
				}
			}
		}
	}
	return r, true
}

func (s netState) linkName(index int) string {
	for _, l := range s.Links {
		if l.Index == index {
			return l.Name
		}
	}
	return strconv.Itoa(index)
}

// defaultRoutes are the main table's default routes, lowest metric first.
func (s netState) defaultRoutes(family string) []netRoute {
	var routes []netRoute
	for _, r := range s.Routes {
		if r.Family == family && r.DstLen == 0 && r.Table == unix.RT_TABLE_MAIN {
			routes = append(routes, r)
		}
	}
	slices.SortStableFunc(routes, func(a, b netRoute) int { return int(a.Metric) - int(b.Metric) })
	return routes
}

func (r netRoute) String(s netState) string {
	via := "direct"
	if r.Gateway.IsValid() {
		via = "via " + r.Gateway.String()
	}
	line := fmt.Sprintf("%s · %s · %s", r.Family, via, routeOrigin(r.Protocol))
	if r.Metric != 0 {
		line += fmt.Sprintf(" · metric %d", r.Metric)
	}
	return line
}

// cardRoutes lists each card's default routes as "IPv4 · via 192.0.2.1 · DHCP",
// including those in a table a policy rule uses, as wg-quick sets up.
func (s netState) cardRoutes() map[string][]string {
	out := map[string][]string{}
	for _, family := range []string{"IPv4", "IPv6"} {
		var routes []netRoute
		for _, r := range s.Routes {
			if r.Family == family && r.DstLen == 0 && s.Tables[r.Table] {
				routes = append(routes, r)
			}
		}
		slices.SortStableFunc(routes, func(a, b netRoute) int {
			if (a.Table == unix.RT_TABLE_MAIN) != (b.Table == unix.RT_TABLE_MAIN) {
				if a.Table == unix.RT_TABLE_MAIN {
					return -1
				}
				return 1
			}
			return int(a.Metric) - int(b.Metric)
		})
		for _, r := range routes {
			name, line := s.linkName(r.Index), r.String(s)
			if r.Table != unix.RT_TABLE_MAIN {
				line += fmt.Sprintf(" · table %d by policy rule", r.Table)
			}
			out[name] = append(out[name], line)
		}
	}
	return out
}

// routeOrigin names how a route was added. ifupdown and manual routes are
// "boot" routes.
func routeOrigin(protocol uint8) string {
	switch protocol {
	case unix.RTPROT_BOOT, unix.RTPROT_STATIC:
		return "static"
	case unix.RTPROT_DHCP:
		return "DHCP"
	case unix.RTPROT_RA:
		return "router advertisement"
	case unix.RTPROT_KERNEL:
		return "kernel"
	}
	return fmt.Sprintf("protocol %d", protocol)
}

func vpnLink(l netLink) bool {
	return l.Kind == "wireguard" || l.Kind == "tun" || l.Kind == "ppp" || l.PPP
}

// vpn says which tunnel interfaces are up and whether they carry all
// traffic: a default route through them in a table that is in use, as
// wg-quick sets up, or the two half routes OpenVPN uses.
func (s netState) vpn() string {
	var found []string
	for _, l := range s.Links {
		if !vpnLink(l) || !l.Up {
			continue
		}
		halves := map[string]int{}
		all := false
		for _, r := range s.Routes {
			if r.Index != l.Index || !s.Tables[r.Table] {
				continue
			}
			switch r.DstLen {
			case 0:
				all = true
			case 1:
				halves[r.Family]++
			}
		}
		for _, n := range halves {
			all = all || n >= 2
		}
		scope := "split"
		if all {
			scope = "all traffic"
		}
		found = append(found, l.Name+" up · "+scope)
	}
	if len(found) == 0 {
		return "no VPN"
	}
	return strings.Join(found, ", ")
}

// mainAddress is the address of the card that carries the default route:
// the first IPv4 address, or the first global IPv6 address.
func mainAddress(networks []nicView, card, family string) string {
	for _, nic := range networks {
		if nic.Name != card {
			continue
		}
		for _, address := range nic.Addresses {
			prefix, err := netip.ParsePrefix(address)
			if err != nil {
				continue
			}
			if family == "IPv4" && prefix.Addr().Is4() ||
				family == "IPv6" && prefix.Addr().Is6() && addressScope(address) != "this link only" {
				return prefix.Addr().String()
			}
		}
	}
	return ""
}

// Connections

type connection struct {
	Port          port
	Local, Remote netip.AddrPort
	State, Owner  string
}

var tcpStates = map[string]string{
	"01": "established", "02": "syn-sent", "03": "syn-received", "04": "fin-wait", "05": "fin-wait",
	"06": "time-wait", "07": "closed", "08": "close-wait", "09": "last-ack", "0B": "closing",
}

// inspectConnections lists the inbound TCP connections to listening ports.
// A socket counts as inbound when its local port and address belong to a
// listener; outbound connections never share a port with a listener there.
func inspectConnections(listeners []listener) ([]connection, error) {
	sockets, err := procSockets("tcp")
	if err != nil {
		return nil, err
	}
	bound := map[uint16][]netip.Addr{}
	for _, s := range sockets {
		if s.listening() {
			bound[s.Local.Port()] = append(bound[s.Local.Port()], s.Local.Addr())
		}
	}
	for _, l := range listeners {
		if l.Port.Protocol == "tcp" {
			bound[l.Port.Number] = append(bound[l.Port.Number], l.Addr)
		}
	}
	var conns []connection
	inodes := map[string]bool{}
	var socketInodes []string
	for _, s := range sockets {
		if s.listening() || s.State == "0A" {
			continue
		}
		addrs := bound[s.Local.Port()]
		if !slices.ContainsFunc(addrs, func(a netip.Addr) bool { return a.IsUnspecified() || a == s.Local.Addr() }) {
			continue
		}
		state := tcpStates[s.State]
		if state == "" {
			state = "state " + s.State
		}
		conns = append(conns, connection{Port: port{"tcp", s.Local.Port()}, Local: s.Local, Remote: s.Peer, State: state})
		socketInodes = append(socketInodes, s.Inode)
		if s.Inode != "0" {
			inodes[s.Inode] = true
		}
	}
	owners := resolveOwners(inodes)
	for i := range conns {
		if socketInodes[i] != "0" {
			conns[i].Owner = ownerText(owners[socketInodes[i]])
		}
	}
	return conns, nil
}

func established(conns []connection, p port) int {
	n := 0
	for _, c := range conns {
		if c.Port == p && c.State == "established" {
			n++
		}
	}
	return n
}
