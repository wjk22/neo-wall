package main

import (
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

type dockerBinding struct {
	Host     netip.AddrPort
	Protocol string
}

func (b dockerBinding) service() port { return port{b.Protocol, b.Host.Port()} }

func (b dockerBinding) String() string { return b.Host.String() + "/" + b.Protocol }

func parseDockerBinding(value string) (dockerBinding, bool) {
	addr, protocol, _ := strings.Cut(value, "/")
	host, err := netip.ParseAddrPort(addr)
	b := dockerBinding{host, protocol}
	return b, err == nil && host.Addr().IsUnspecified() && validPort(b.service())
}

func bindingFor(l listener) dockerBinding {
	return dockerBinding{netip.AddrPortFrom(l.Addr, l.Port.Number), l.Port.Protocol}
}

const dockerBlockComment = "nwall Docker block "

type dockerPort struct {
	IP                      string
	PrivatePort, PublicPort uint16
	Type                    string
}

type dockerMapping struct {
	dockerBinding
	Target uint16
}

type dockerContainer struct {
	ID, State       string
	Names           []string
	Labels          map[string]string
	Ports           []dockerPort
	HostConfig      struct{ NetworkMode string }
	NetworkSettings struct {
		Networks map[string]struct{ NetworkID, GlobalIPv6Address string }
	}

	Listeners   []listener
	DetailError string
	pids        []int
}

func (c dockerContainer) name() string {
	if len(c.Names) == 0 {
		return terminalText(c.ID)
	}
	return terminalText(strings.TrimPrefix(c.Names[0], "/"))
}

func (c dockerContainer) host() bool { return c.HostConfig.NetworkMode == "host" }

func (c dockerContainer) active() bool { return c.State == "running" || c.State == "paused" }

func (c dockerContainer) published() []dockerMapping {
	if !c.active() {
		return nil
	}
	var mappings []dockerMapping
	for _, p := range c.Ports {
		addr, err := netip.ParseAddr(p.IP)
		if err != nil || !validPort(port{p.Type, p.PublicPort}) || p.PrivatePort == 0 {
			continue
		}
		mappings = append(mappings, dockerMapping{
			dockerBinding{netip.AddrPortFrom(addr.Unmap(), p.PublicPort), p.Type}, p.PrivatePort,
		})
	}
	slices.SortFunc(mappings, func(a, b dockerMapping) int { return strings.Compare(a.String(), b.String()) })
	return mappings
}

type dockerNetwork struct {
	ID, Name, Driver string
	IPAM             struct{ Config []struct{ Subnet string } }
}

func (n dockerNetwork) subnets() string {
	var subnets []string
	for _, x := range n.IPAM.Config {
		if x.Subnet != "" {
			subnets = append(subnets, terminalText(x.Subnet))
		}
	}
	return strings.Join(subnets, ", ")
}

func (n dockerNetwork) summary() string {
	line := terminalText(n.Name) + " · " + terminalText(n.Driver)
	if subnets := n.subnets(); subnets != "" {
		line += " · " + subnets
	}
	return line
}

type dockerView struct {
	Present     bool
	Mode, Error string
	Containers  []dockerContainer
	Networks    []dockerNetwork
	Blocked     map[dockerBinding]bool
	ProxyAccess map[dockerBinding]string
	Relay       relayView
}

func (c dockerContainer) hasIPv6() bool {
	for _, endpoint := range c.NetworkSettings.Networks {
		if endpoint.GlobalIPv6Address != "" {
			return true
		}
	}
	return false
}

func inspectDocker(rules []nftItem) dockerView {
	v := dockerView{Mode: dockerMode(rules), Blocked: map[dockerBinding]bool{}}
	v.Present = v.Mode != ""
	for _, item := range rules {
		rule := item.Rule
		if rule == nil || rule.Family != "inet" || rule.Table != "nwall" || rule.Chain != "docker_ingress" {
			continue
		}
		if value, ok := strings.CutPrefix(rule.Comment, dockerBlockComment); ok {
			if binding, valid := parseDockerBinding(value); valid {
				v.Blocked[binding] = true
			}
		}
	}

	client, err := dockerClient()
	if client != nil {
		v.Present = true
		err = v.collect(client)
	}
	if err != nil {
		v.Error = "Docker socket: " + displayError(err)
	}
	v.Relay = detectRelay(client, v.Containers)
	return v
}

func dockerContainers(client *http.Client) ([]dockerContainer, error) {
	var containers []dockerContainer
	if err := dockerGet(client, "/containers/json?all=1", &containers); err != nil {
		return nil, err
	}
	slices.SortFunc(containers, func(a, b dockerContainer) int { return strings.Compare(a.name(), b.name()) })
	return containers, nil
}

func (v *dockerView) collect(client *http.Client) error {
	containers, err := dockerContainers(client)
	if err != nil {
		return err
	}
	v.Containers = containers
	for i := range v.Containers {
		c := &v.Containers[i]
		if c.host() && c.active() {
			pids, err := dockerPIDs(client, c.ID)
			if err != nil {
				c.DetailError = "Listening ports unavailable: " + displayError(err)
			}
			c.pids = pids
		}
	}
	if err := dockerGet(client, "/networks", &v.Networks); err != nil {
		return err
	}
	slices.SortFunc(v.Networks, func(a, b dockerNetwork) int { return strings.Compare(a.Name, b.Name) })
	return nil
}

func dockerPIDs(client *http.Client, id string) ([]int, error) {
	var top struct {
		Titles    []string
		Processes [][]string
	}
	path := "/containers/" + url.PathEscape(id) + "/top?ps_args=-eo%20pid"
	if err := dockerGet(client, path, &top); err != nil {
		return nil, err
	}
	column := slices.Index(top.Titles, "PID")
	if column < 0 {
		return nil, fmt.Errorf("Docker did not return host PIDs")
	}
	var pids []int
	for _, process := range top.Processes {
		if column < len(process) {
			if pid, err := strconv.Atoi(process[column]); err == nil && pid > 0 {
				pids = append(pids, pid)
			}
		}
	}
	return pids, nil
}

func (v *dockerView) hostListeners(sockets []socket, policy rulesIndex) {
	for i := range v.Containers {
		c := &v.Containers[i]
		inodes := map[string]bool{}
		for _, pid := range c.pids {
			for _, inode := range socketFDs(pid) {
				inodes[inode] = true
			}
		}
		for _, s := range sockets {
			if inodes[s.Inode] {
				l := listener{Port: port{s.Protocol, s.Local.Port()}, Addr: s.Local.Addr()}
				l.Access, l.Reason = access(l, policy)
				c.Listeners = append(c.Listeners, l)
			}
		}
		slices.SortFunc(c.Listeners, func(a, b listener) int {
			if a.Port.Number != b.Port.Number {
				return int(a.Port.Number) - int(b.Port.Number)
			}
			if order := strings.Compare(a.Port.Protocol, b.Port.Protocol); order != 0 {
				return order
			}
			return a.Addr.Compare(b.Addr)
		})
	}
}

func (c dockerContainer) onNetwork(n dockerNetwork) bool {
	endpoint, ok := c.NetworkSettings.Networks[n.Name]
	return ok && (endpoint.NetworkID == "" || endpoint.NetworkID == n.ID) || c.host() && n.Driver == "host"
}
