package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
)

type listener struct {
	Port              port
	Addr              netip.Addr
	Owner             string
	Published         bool
	Access, Reason    string
	Accepted, Dropped uint64
}

type portView struct {
	Listeners []listener
	Networks  []string
	Docker    string
	Error     string
}

type dockerPort struct {
	IP         string
	PublicPort uint16
	Type       string
}

type dockerContainer struct {
	Names []string
	Ports []dockerPort
}

type dockerNetwork struct {
	Name, Driver string
	IPAM         struct{ Config []struct{ Subnet string } }
}

func dockerMode(rules []nftItem) string {
	for _, item := range rules {
		if item.Table != nil && item.Table.Name == "docker-bridges" {
			return "native nftables"
		}
	}
	if dockerIPTables(rules) {
		return "iptables-nft"
	}
	return ""
}

func dockerIPTables(rules []nftItem) bool {
	for _, item := range rules {
		if c := item.Chain; c != nil && c.Table == "filter" &&
			(c.Name == "DOCKER-USER" || c.Name == "DOCKER-FORWARD" || c.Name == "DOCKER") {
			return true
		}
	}
	return false
}

func dockerClient() (*http.Client, error) {
	const socket = "/var/run/docker.sock"
	if _, err := os.Stat(socket); os.IsNotExist(err) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	transport := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		},
	}
	return &http.Client{Transport: transport, Timeout: 2 * time.Second}, nil
}

func dockerGet(client *http.Client, path string, value any) error {
	resp, err := client.Get("http://docker" + path)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("Docker %s responded with %s", path, resp.Status)
	}
	return json.NewDecoder(resp.Body).Decode(value)
}

func dockerInfo() ([]dockerContainer, []dockerNetwork, error) {
	client, err := dockerClient()
	if err != nil || client == nil {
		return nil, nil, err
	}
	var containers []dockerContainer
	var networks []dockerNetwork
	if err := dockerGet(client, "/containers/json", &containers); err != nil {
		return nil, nil, err
	}
	err = dockerGet(client, "/networks", &networks)
	return containers, networks, err
}

func dockerPublishedPorts(rules []nftItem) ([]dockerContainer, error) {
	client, err := dockerClient()
	if err != nil {
		return nil, fmt.Errorf("cannot check Docker published ports: %w", err)
	}
	if client == nil {
		if dockerMode(rules) != "" {
			return nil, fmt.Errorf("cannot check Docker published ports without the Docker socket")
		}
		return nil, nil
	}
	var containers []dockerContainer
	if err := dockerGet(client, "/containers/json", &containers); err != nil {
		return nil, fmt.Errorf("cannot check Docker published ports: %w", err)
	}
	return containers, nil
}

func scanListeners() ([]socket, map[string][]string, error) {
	tcp, err := procSockets("tcp")
	if err != nil {
		return nil, nil, err
	}
	udp, err := procSockets("udp")
	if err != nil {
		return nil, nil, err
	}
	sockets := slices.DeleteFunc(append(tcp, udp...), func(s socket) bool { return !s.listening() })
	inodes := make(map[string]bool)
	for _, s := range sockets {
		inodes[s.Inode] = true
	}
	return sockets, resolveOwners(inodes), nil
}

func ipv6ListenerWarnings(sockets []socket) []string {
	inodes := make(map[string]bool)
	for _, s := range sockets {
		if s.listening() && s.Local.Addr().Is6() && s.Local.Addr().IsUnspecified() {
			inodes[s.Inode] = true
		}
	}
	owners := resolveOwners(inodes)
	warnings := []string{}
	for _, s := range sockets {
		if inodes[s.Inode] {
			warnings = append(warnings, fmt.Sprintf("IPv6 wildcard listener affected: %s/%s · %s", s.Local, s.Protocol, ownerText(owners[s.Inode])))
		}
	}
	slices.Sort(warnings)
	return slices.Compact(warnings)
}

func ownerText(owners []string) string {
	if len(owners) == 0 {
		return "process unknown"
	}
	slices.Sort(owners)
	return strings.Join(slices.Compact(owners), ", ")
}

func terminalText(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return '�'
		}
		return r
	}, s)
}

func inspectPorts(rules []nftItem) (portView, error) {
	view := portView{Docker: dockerMode(rules)}
	sockets, owners, err := scanListeners()
	if err != nil {
		return view, err
	}
	containers, networks, dockerErr := dockerInfo()
	if dockerErr != nil {
		view.Error = "Docker socket: " + terminalText(dockerErr.Error())
	}
	for _, c := range containers {
		name := "Docker container"
		if len(c.Names) != 0 {
			name = terminalText(strings.TrimPrefix(c.Names[0], "/"))
		}
		for _, x := range c.Ports {
			addr, err := netip.ParseAddr(x.IP)
			p := port{x.Type, x.PublicPort}
			if err != nil || !validPort(p) {
				continue
			}
			l := listener{Port: p, Addr: addr.Unmap(), Owner: name, Published: true}
			view.Listeners = append(view.Listeners, l)
		}
	}
	for _, s := range sockets {
		p := port{s.Protocol, s.Local.Port()}
		owner := ownerText(owners[s.Inode])
		if strings.Contains(owner, "docker-proxy (") &&
			slices.ContainsFunc(view.Listeners, func(l listener) bool { return l.Port == p && l.Addr == s.Local.Addr() }) {
			continue
		}
		view.Listeners = append(view.Listeners, listener{Port: p, Addr: s.Local.Addr(), Owner: owner})
	}
	accepted, dropped := portCounters(rules)
	policy := indexRules(rules)
	addresses, err := net.InterfaceAddrs()
	if err != nil {
		return view, err
	}
	for _, address := range addresses {
		prefix, err := netip.ParsePrefix(address.String())
		if err == nil {
			policy.Local = append(policy.Local, prefix.Addr().Unmap())
		}
	}
	for i, l := range view.Listeners {
		l.Accepted, l.Dropped = accepted[l.Port], dropped[l.Port]
		l.Access, l.Reason = access(l, policy)
		view.Listeners[i] = l
	}
	slices.SortFunc(view.Listeners, func(a, b listener) int {
		if a.Port.Number != b.Port.Number {
			return int(a.Port.Number) - int(b.Port.Number)
		}
		if n := strings.Compare(a.Port.Protocol, b.Port.Protocol); n != 0 {
			return n
		}
		return a.Addr.Compare(b.Addr)
	})
	for _, n := range networks {
		subnets := []string{}
		for _, x := range n.IPAM.Config {
			if x.Subnet != "" {
				subnets = append(subnets, terminalText(x.Subnet))
			}
		}
		line := fmt.Sprintf("%s · %s", terminalText(n.Name), terminalText(n.Driver))
		if len(subnets) != 0 {
			line += " · " + strings.Join(subnets, ", ")
		}
		view.Networks = append(view.Networks, line)
	}
	slices.Sort(view.Networks)
	return view, nil
}

func portCounters(rules []nftItem) (map[port]uint64, map[port]uint64) {
	accepted, dropped := map[port]uint64{}, map[port]uint64{}
	for _, item := range rules {
		s := item.Set
		if s == nil || s.Family != "inet" || s.Table != "nwall" {
			continue
		}
		protocol, action, found := strings.Cut(s.Name, "_")
		if !found || (action != "accept" && action != "drop") {
			continue
		}
		for _, entry := range s.Elements {
			elem := object(object(entry)["elem"])
			counter := object(elem["counter"])
			n, ok := elem["val"].(float64)
			packets, counted := counter["packets"].(float64)
			if !ok || !counted || n < 1 || n > 65535 || packets < 0 {
				continue
			}
			p := port{protocol, uint16(n)}
			if action == "accept" {
				accepted[p] = uint64(packets)
			} else {
				dropped[p] = uint64(packets)
			}
		}
	}
	return accepted, dropped
}

func object(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

type chainKey struct{ family, table, chain string }

type rulesIndex struct {
	Input []nftChain
	Rules map[chainKey][]nftRule
	Local []netip.Addr
}

func indexRules(items []nftItem) rulesIndex {
	index := rulesIndex{Rules: map[chainKey][]nftRule{}}
	for _, item := range items {
		if c := item.Chain; c != nil && (c.Hook == "input" || c.Hook == "prerouting" || c.Hook == "ingress") {
			index.Input = append(index.Input, *c)
		}
		if r := item.Rule; r != nil {
			key := chainKey{r.Family, r.Table, r.Chain}
			index.Rules[key] = append(index.Rules[key], *r)
		}
	}
	return index
}

type outcomes uint8

const (
	continues outcomes = 1 << iota
	allows
	blocks
	returns
)

type packet struct {
	port
	family string
	addr   netip.Addr
	local  bool
}

func access(l listener, index rulesIndex) (string, string) {
	if l.Addr.IsLoopback() {
		return "Local only", "The listener is bound to a loopback address."
	}
	if l.Published {
		return "Docker published", "Docker can send published traffic through forwarding, bypassing host input rules."
	}
	family := addressFamily(l.Addr)
	destinations := []netip.Addr{l.Addr}
	if l.Addr.IsUnspecified() && len(index.Local) > 0 {
		destinations = nil
		for _, addr := range index.Local {
			if !addr.IsLoopback() && addressFamily(addr) == family {
				destinations = append(destinations, addr)
			}
		}
		if len(destinations) == 0 {
			return "Host verdict uncertain", "This address family has no non-loopback address configured on the host."
		}
	}
	var overall outcomes
	reason := ""
	for _, addr := range destinations {
		pkt := packet{l.Port, family, addr, slices.Contains(index.Local, addr)}
		verdict := allows
		for _, c := range index.Input {
			if c.Family != family && c.Family != "inet" && c.Family != "netdev" {
				continue
			}
			key := chainKey{c.Family, c.Table, c.Name}
			result, matched := index.evaluate(key, pkt, 0)
			if result&(continues|returns) != 0 {
				result &= ^(continues | returns)
				if c.Policy == "drop" {
					result |= blocks
				} else {
					result |= allows
				}
			}
			combined := (verdict | result) & blocks
			if verdict&allows != 0 && result&allows != 0 {
				combined |= allows
			}
			verdict = combined
			if result == blocks {
				verdict = blocks
				reason = c.Table + "/" + c.Name + " drops new traffic"
			} else if matched != "" {
				reason = matched
			}
		}
		overall |= verdict
	}
	switch overall {
	case allows:
		if reason != "" {
			return "Allowed by host firewall", "Allowed because rule " + terminalText(reason) + " matches."
		}
		return "Allowed by host firewall", "The observed host firewall accepts new traffic on this port."
	case blocks:
		return "Blocked", "Blocked because " + terminalText(reason) + "."
	default:
		if reason != "" {
			return "Conditional host access", "Rule " + terminalText(reason) + " applies only to matching traffic."
		}
		return "Host verdict uncertain", "The host rules depend on packet attributes this view cannot infer."
	}
}

func (index rulesIndex) evaluate(key chainKey, pkt packet, depth int) (outcomes, string) {
	if depth > 16 {
		return allows | blocks | continues, ""
	}
	result := continues
	reason := ""
	for _, r := range index.Rules[key] {
		if result&continues == 0 {
			break
		}
		certain := true
		action := continues
		for _, expr := range r.Expr {
			for statement, value := range expr {
				switch statement {
				case "match":
					switch matches(object(value), pkt) {
					case -1:
						action = 0
					case 0:
						certain = false
					}
				case "counter", "log", "set", "comment":
				case "accept":
					if action != 0 {
						action = allows
					}
				case "drop", "reject":
					if action != 0 {
						action = blocks
					}
				case "return":
					if action != 0 {
						action = returns
					}
				case "jump", "goto":
					if action != 0 {
						target, _ := object(value)["target"].(string)
						action, _ = index.evaluate(chainKey{key.family, key.table, target}, pkt, depth+1)
						if action&returns != 0 {
							action = action&^returns | continues
						}
						if statement == "goto" && action&continues != 0 {
							action = action&^continues | returns
						}
					}
				default:
					certain = false
					if action != 0 {
						// Unknown statements may change the filtering or routing decision.
						action |= allows | blocks
					}
				}
			}
			if action == 0 {
				break
			}
		}
		if action == 0 {
			continue
		}
		if certain {
			result &^= continues
		}
		result |= action
		if r.Comment != "" && action&allows != 0 {
			reason = r.Comment
		}
	}
	return result, reason
}

func matches(m map[string]any, pkt packet) int {
	left, right := object(m["left"]), m["right"]
	op, _ := m["op"].(string)
	var value any
	if p := object(left["payload"]); p != nil {
		protocol, _ := p["protocol"].(string)
		switch protocol {
		case "tcp", "udp":
			if protocol != pkt.Protocol {
				return -1
			}
			if p["field"] == "dport" {
				value = float64(pkt.Number)
			}
		case "ip", "ip6":
			if protocol != pkt.family {
				return -1
			}
			if p["field"] == "daddr" && !pkt.addr.IsUnspecified() {
				value = pkt.addr.String()
			}
			if p["field"] == "protocol" {
				value = pkt.Protocol
			}
		case "icmp", "icmpv6":
			return -1
		}
	}
	if key := object(left["meta"])["key"]; key != nil {
		switch key {
		case "l4proto":
			value = pkt.Protocol
		case "nfproto":
			value = "ipv4"
			if pkt.family == "ip6" {
				value = "ipv6"
			}
		case "iifname":
			if right == "lo" {
				value = ""
			}
		}
	}
	if object(left["ct"])["key"] == "state" {
		value = "new"
	}
	if fib := object(left["fib"]); pkt.local && fib["result"] == "type" {
		if flags, ok := fib["flags"].([]any); ok && len(flags) == 1 && flags[0] == "daddr" {
			value = "local"
		}
	}
	if value == nil || op != "==" && op != "!=" && op != "in" {
		return 0
	}
	result := scalarMatch(value, right)
	if op == "!=" {
		result = -result
	}
	return result
}

func scalarMatch(value, right any) int {
	if right == nil {
		return 0
	}
	switch r := right.(type) {
	case string:
		if strings.HasPrefix(r, "@") {
			return 0
		}
		if value == r {
			return 1
		}
		return -1
	case float64:
		if value == r {
			return 1
		}
		if proto, ok := value.(string); ok {
			if r == 6 && proto == "tcp" || r == 17 && proto == "udp" {
				return 1
			}
		}
		return -1
	case []any:
		uncertain := false
		for _, x := range r {
			switch scalarMatch(value, x) {
			case 1:
				return 1
			case 0:
				uncertain = true
			}
		}
		if uncertain {
			return 0
		}
		return -1
	case map[string]any:
		if inner, ok := r["set"]; ok {
			return scalarMatch(value, inner)
		}
		if p := object(r["prefix"]); p != nil {
			v, ok := value.(string)
			base, baseOK := p["addr"].(string)
			length, lengthOK := p["len"].(float64)
			if ok && baseOK && lengthOK {
				addr, err := netip.ParseAddr(v)
				prefix, parseErr := netip.ParsePrefix(base + "/" + strconv.Itoa(int(length)))
				if err == nil && parseErr == nil {
					if prefix.Contains(addr) {
						return 1
					}
					return -1
				}
			}
		}
		if interval, ok := r["range"].([]any); ok && len(interval) == 2 {
			n, nOK := value.(float64)
			a, aOK := interval[0].(float64)
			b, bOK := interval[1].(float64)
			if nOK && aOK && bOK {
				if a <= n && n <= b {
					return 1
				}
				return -1
			}
		}
	}
	return 0
}
