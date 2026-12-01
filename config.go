package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

const (
	blockStart = "# BEGIN NWALL\n"
	blockEnd   = "# END NWALL\n"
	tableReset = "table inet nwall {}\ndelete table inet nwall\n"
)

type port struct {
	Protocol string
	Number   uint16
}

func (p port) String() string { return fmt.Sprintf("%d/%s", p.Number, p.Protocol) }

type portForward struct {
	Listen port
	Target netip.AddrPort
}

type natPair struct{ LAN, WAN string }

type firewall struct {
	Deny, SSH, Ping bool
	SSHPort         uint16
	SSHSource       netip.Prefix
	Ports           []port
	Forwards        []portForward
	NAT             natPair
}

func defaults(sshPort uint16) firewall {
	return firewall{Deny: true, SSH: true, SSHPort: sshPort, Ping: true}
}

func validPort(p port) bool {
	return p.Number != 0 && (p.Protocol == "tcp" || p.Protocol == "udp")
}

func parsePort(s string) (port, error) {
	number, protocol, found := strings.Cut(strings.ToLower(s), "/")
	if !found {
		protocol = "tcp"
	}
	n, err := strconv.ParseUint(number, 10, 16)
	p := port{protocol, uint16(n)}
	if err != nil || !validPort(p) {
		return port{}, fmt.Errorf("enter a port from 1 to 65535, optionally followed by /tcp or /udp")
	}
	return p, nil
}

func validInterface(name string) bool {
	return len(name) > 0 && len(name) <= 15 && name != "." && name != ".." &&
		!strings.ContainsAny(name, "/\x00*?[]\n\r\t \\\"")
}

func (f firewall) validate() error {
	if f.SSHPort == 0 {
		return errors.New("SSH needs a port from 1 to 65535")
	}
	if f.SSHSource.IsValid() && f.SSHSource.Addr().Is4In6() {
		return errors.New("use an IPv4 or IPv6 source prefix")
	}
	if f.NAT != (natPair{}) &&
		(!validInterface(f.NAT.LAN) || !validInterface(f.NAT.WAN) ||
			f.NAT.LAN == f.NAT.WAN || f.NAT.LAN == "lo" || f.NAT.WAN == "lo") {
		return errors.New("pick two different non-loopback interfaces")
	}
	seen := make(map[port]bool)
	for _, p := range f.Ports {
		if !validPort(p) || seen[p] {
			return fmt.Errorf("invalid or duplicate open port %s", p)
		}
		seen[p] = true
	}
	if len(f.Forwards) > 0 && !f.natEnabled() {
		return errors.New("enable NAT before adding port forwards")
	}
	for _, forward := range f.Forwards {
		address := forward.Target.Addr()
		if !validPort(forward.Listen) || !address.Is4() || !address.IsGlobalUnicast() || forward.Target.Port() == 0 {
			return fmt.Errorf("port forward %s needs a unicast IPv4 address and destination port", forward.Listen)
		}
		if seen[forward.Listen] {
			return fmt.Errorf("port forward %s conflicts with an open port or another forward", forward.Listen)
		}
		seen[forward.Listen] = true
		if f.SSH && forward.Listen == (port{"tcp", f.SSHPort}) {
			return fmt.Errorf("port forward %s conflicts with the configured SSH allowance", forward.Listen)
		}
	}
	return nil
}

func (f firewall) natEnabled() bool {
	return f.NAT != (natPair{})
}

func (f firewall) checkForwardBindings(sshPorts []uint16, docker []dockerContainer) error {
	for _, forward := range f.Forwards {
		p := forward.Listen
		if p.Protocol == "tcp" && slices.Contains(sshPorts, p.Number) {
			return fmt.Errorf("port forward %s conflicts with an sshd listener or active SSH transport", p)
		}
		for _, container := range docker {
			if slices.ContainsFunc(container.Ports, func(published dockerPort) bool {
				return published.PublicPort == p.Number && published.Type == p.Protocol
			}) {
				return fmt.Errorf("port forward %s conflicts with a Docker published port", p)
			}
		}
	}
	return nil
}

func (f firewall) touchesSSH(previous firewall, sshPorts []uint16) bool {
	if f.Deny != previous.Deny || f.SSH != previous.SSH ||
		f.SSHPort != previous.SSHPort || f.SSHSource != previous.SSHSource {
		return true
	}
	for _, number := range append(slices.Clone(sshPorts), f.SSHPort) {
		p := port{"tcp", number}
		if slices.Contains(f.Ports, p) != slices.Contains(previous.Ports, p) ||
			f.forwardTarget(p) != previous.forwardTarget(p) {
			return true
		}
	}
	return false
}

func (f firewall) forwardTarget(p port) netip.AddrPort {
	for _, forward := range f.Forwards {
		if forward.Listen == p {
			return forward.Target
		}
	}
	return netip.AddrPort{}
}

func (f firewall) render(peer *sshSession) string {
	return f.renderRules(peer, false)
}

// Use the historical format only to recognize a managed block saved by 0.1.2.
func (f firewall) renderRules(peer *sshSession, legacy bool) string {
	var b strings.Builder
	b.WriteString(tableReset)
	b.WriteString("table inet nwall {\n")
	for _, protocol := range []string{"tcp", "udp"} {
		for _, action := range []string{"accept", "drop"} {
			fmt.Fprintf(&b, "\tset %s_%s { type inet_service; flags dynamic; counter; }\n", protocol, action)
		}
	}
	b.WriteString("\tchain accept_port {\n")
	writeVerdict(&b, "accept")
	b.WriteString("\t}\n\tchain drop_port {\n")
	writeVerdict(&b, "drop")
	b.WriteString("\t}\n\tchain input {\n")
	policy := "accept"
	if f.Deny {
		policy = "drop"
	}
	fmt.Fprintf(&b, "\t\ttype filter hook input priority filter; policy %s;\n", policy)
	b.WriteString("\t\tiifname \"lo\" accept\n")
	if peer != nil {
		fmt.Fprintf(&b, "\t\t%s accept comment \"nwall current SSH session\"\n", peer.inputMatch())
	}
	b.WriteString("\t\tct direction original ct state established,related jump accept_port\n")
	b.WriteString("\t\tct state established,related accept\n")
	b.WriteString("\t\tudp sport 67 udp dport 68 accept\n")
	b.WriteString("\t\tudp sport 547 udp dport 546 accept\n")
	if f.SSH {
		source := ""
		if f.SSHSource.IsValid() {
			source = fmt.Sprintf("%s saddr %s ", addressFamily(f.SSHSource.Addr()), f.SSHSource)
		}
		fmt.Fprintf(&b, "\t\t%stcp dport %d jump accept_port comment \"nwall SSH\"\n", source, f.SSHPort)
	}
	if f.Ping {
		b.WriteString("\t\tip protocol icmp icmp type echo-request accept\n")
		b.WriteString("\t\tmeta l4proto ipv6-icmp icmpv6 type echo-request accept\n")
	}
	b.WriteString("\t\tmeta l4proto ipv6-icmp icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem, nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept\n")
	for _, p := range f.Ports {
		fmt.Fprintf(&b, "\t\t%s dport %d jump accept_port comment \"nwall open %s\"\n", p.Protocol, p.Number, p)
	}
	fmt.Fprintf(&b, "\t\tjump %s_port\n\t}\n", policy)
	b.WriteString("\tchain output { type filter hook output priority filter; policy accept; }\n")

	if f.natEnabled() {
		fmt.Fprintf(&b, "\tchain forward {\n\t\ttype filter hook forward priority filter; policy accept;\n")
		ipv4 := "meta nfproto ipv4 "
		if legacy {
			ipv4 = ""
		}
		fmt.Fprintf(&b, "\t\t%siifname %q oifname %q ct state established,related accept\n", ipv4, f.NAT.WAN, f.NAT.LAN)
		for _, forward := range f.Forwards {
			family := "ip"
			if legacy {
				family = addressFamily(forward.Target.Addr())
			}
			fmt.Fprintf(&b, "\t\tiifname %q oifname %q ct status dnat %s daddr %s %s dport %d ct original proto-dst %d accept\n",
				f.NAT.WAN, f.NAT.LAN, family, forward.Target.Addr(),
				forward.Listen.Protocol, forward.Target.Port(), forward.Listen.Number)
		}
		fmt.Fprintf(&b, "\t\t%siifname %q oifname %q ct state new drop\n", ipv4, f.NAT.WAN, f.NAT.LAN)
		b.WriteString("\t}\n")
		fmt.Fprintf(&b, "\tchain postrouting {\n\t\ttype nat hook postrouting priority srcnat; policy accept;\n"+
			"\t\tmeta nfproto ipv4 iifname %q oifname %q masquerade\n\t}\n", f.NAT.LAN, f.NAT.WAN)
	}
	if len(f.Forwards) > 0 && (legacy || f.natEnabled()) {
		b.WriteString("\tchain prerouting {\n\t\ttype nat hook prerouting priority dstnat + 5; policy accept;\n")
		for _, forward := range f.Forwards {
			family, protocol := "ip", "ipv4"
			if legacy && forward.Target.Addr().Is6() {
				family, protocol = "ip6", "ipv6"
			}
			fmt.Fprintf(&b, "\t\tmeta nfproto %s fib daddr type local %s dport %d counter dnat %s to %s\n",
				protocol, forward.Listen.Protocol, forward.Listen.Number, family, forward.Target)
		}
		b.WriteString("\t}\n")
	}
	b.WriteString("}\n")
	return b.String()
}

func writeVerdict(b *strings.Builder, action string) {
	for _, protocol := range []string{"tcp", "udp"} {
		fmt.Fprintf(b, "\t\tmeta l4proto %s add @%s_%s { %s dport counter }\n", protocol, protocol, action, protocol)
	}
	fmt.Fprintf(b, "\t\t%s\n", action)
}

func addressFamily(addr netip.Addr) string {
	if addr.Is4() {
		return "ip"
	}
	return "ip6"
}

// The marker comment records UI settings, including an SSH port while its rule is off.
// The only file loaded by nft is ordinary nft syntax. Refuse to overwrite edits inside our block.
func managed(f *firewall) ([]byte, error) {
	if f == nil {
		return []byte(blockStart + tableReset + blockEnd), nil
	}
	if err := f.validate(); err != nil {
		return nil, err
	}
	return managedBlock(f, false)
}

func managedBlock(f *firewall, legacy bool) ([]byte, error) {
	settings, err := json.Marshal(f)
	if err != nil {
		return nil, err
	}
	return []byte(blockStart + "# nwall " + string(settings) + "\n" + f.renderRules(nil, legacy) + blockEnd), nil
}

func splitConfig(data []byte) (foreign []byte, f *firewall, owned bool, err error) {
	start, end := bytes.Index(data, []byte(blockStart)), bytes.Index(data, []byte(blockEnd))
	switch {
	case start == -1 && end == -1:
		return data, nil, false, nil
	case start < 0 || end <= start || (start > 0 && data[start-1] != '\n') ||
		bytes.Count(data, []byte(blockStart)) != 1 || bytes.Count(data, []byte(blockEnd)) != 1:
		return nil, nil, false, errors.New("nwall markers in /etc/nftables.conf are invalid")
	}
	after := end + len(blockEnd)
	body := data[start+len(blockStart) : end]
	if !bytes.Equal(body, []byte(tableReset)) {
		line, _, ok := bytes.Cut(body, []byte("\n"))
		value, marked := bytes.CutPrefix(line, []byte("# nwall "))
		var parsed firewall
		if !ok || !marked || json.Unmarshal(value, &parsed) != nil {
			return nil, nil, false, errors.New("cannot read the nwall settings in /etc/nftables.conf")
		}
		expected, err := managedBlock(&parsed, false)
		if err != nil {
			return nil, nil, false, err
		}
		if !bytes.Equal(expected, data[start:after]) {
			legacy, err := managedBlock(&parsed, true)
			if err != nil || !bytes.Equal(legacy, data[start:after]) {
				return nil, nil, false, errors.New("the nwall block in /etc/nftables.conf was edited")
			}
		}
		f = &parsed
	}
	foreign = append(bytes.Clone(data[:start]), data[after:]...)
	return foreign, f, true, nil
}

func activeConfig(foreign, block []byte) []byte {
	foreign = bytes.Clone(foreign)
	if len(foreign) > 0 && foreign[len(foreign)-1] != '\n' {
		foreign = append(foreign, '\n')
	}
	return append(foreign, block...)
}
