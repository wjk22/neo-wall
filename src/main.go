package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"reflect"
	"slices"
	"strings"

	tea "charm.land/bubbletea/v2"
	"github.com/aymanbagabas/go-udiff"
	"github.com/charmbracelet/x/term"
)

var (
	buildVersion = "0.1.0+dev"
	buildHash    = "unknown"
)

const usage = `Usage: nwall [command]

  nwall                 Open the firewall screen
  nwall status          Show active firewall and network state
  nwall open PORT       Open a port (PORT/tcp or PORT/udp)
  nwall forward NAME off|on
                        Switch a port forward (name or PORT/tcp or PORT/udp)
  nwall nat LAN WAN     Enable IPv4 NAT from LAN to WAN
  nwall ipv6 off|on     Change the kernel IPv6 setting
  nwall confirm         Confirm a pending apply
  nwall lock            Temporarily block inbound connections
  nwall flush           Unload nwall's active rules
  nwall init            Load the saved nwall rules
  nwall install         Install the binary in /usr/local/bin
  nwall --version       Print the build version
`

func main() {
	if err := dispatch(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func dispatch(args []string) error {
	if len(args) == 1 {
		switch args[0] {
		case "version", "--version":
			fmt.Printf("%s (%s)\n", buildVersion, buildHash)
			return nil
		case "help", "-h", "--help":
			fmt.Print(usage)
			return nil
		}
	}
	if os.Geteuid() != 0 {
		return errors.New("run nwall with sudo")
	}
	platform, err := checkPlatform()
	if err != nil {
		return err
	}
	if platform.PVEVersion != "" {
		return dispatchProxmox(platform, args)
	}
	if len(args) == 1 {
		switch args[0] {
		case "__duo-verified":
			return verifyDuoAuthentication()
		case "__ssh-boot-rollback":
			return rollbackSSHAtBoot(false)
		}
	}
	if len(args) == 2 && args[0] == "__rollback" {
		return rollback(args[1], false)
	}
	if len(args) > 0 && args[0] == "install" {
		if len(args) != 1 {
			return errors.New("usage: nwall install")
		}
		return install(true)
	}
	login, sshErr := activeLogin()
	if len(args) == 0 {
		_, err := tea.NewProgram(newUI(login, sshErr)).Run()
		return err
	}
	command, parameters := args[0], args[1:]
	if sshErr != nil && !allowsUncertainSSH(command) {
		return sshErr
	}
	switch command {
	case "status":
		if len(parameters) != 0 {
			return errors.New("usage: nwall status")
		}
		return status(login, sshErr)
	case "flush", "init", "lock", "confirm":
		if len(parameters) != 0 {
			return fmt.Errorf("usage: nwall %s", command)
		}
		fmt.Println(sshSessionText(login, sshErr))
		return runCommand(command, login.ssh)
	case "open", "forward", "nat", "ipv6":
		return planCommand(command, parameters, login)
	default:
		return fmt.Errorf("unknown command %q. See nwall --help", command)
	}
}

func allowsUncertainSSH(command string) bool {
	switch command {
	case "status", "flush", "init", "lock":
		return true
	}
	return false
}

func runCommand(command string, admin *sshSession) error {
	var err error
	switch command {
	case "confirm":
		var notice string
		notice, err = confirmApply(admin, false)
		if err == nil {
			fmt.Println(notice)
		}
	case "flush":
		err = flush()
		if err == nil {
			fmt.Println("The host is now unprotected by nwall. Run nwall init to reload the saved rules.")
		}
	case "init":
		err = initialize(admin)
		if err == nil {
			fmt.Println("Saved nwall rules loaded.")
		}
	case "lock":
		err = temporaryLock(admin)
		if err == nil {
			fmt.Println("Firewall locked until nwall init or reboot.")
		}
	}
	return err
}

func sshSessionText(login loginSession, err error) string {
	switch {
	case err != nil:
		return "SSH session could not be verified."
	case login.ssh != nil:
		return fmt.Sprintf("SSH session from %s.", login.ssh.Peer.Addr())
	case login.remote:
		return "Remote login detected by logind."
	default:
		return "No SSH session detected."
	}
}

func status(login loginSession, sshErr error) error {
	view, err := inspect()
	if err != nil {
		return err
	}
	fmt.Println(view.System.Debian)
	fmt.Println(view.Host)
	fmt.Println(sshSessionText(login, sshErr))
	fmt.Println(view.FirewallStatus)
	fmt.Printf("IPv6 in the kernel: %s\n", onOff(view.IPv6))
	fmt.Printf("IPv4 forwarding in the kernel: %s\n", onOff(view.Forwarding))
	if view.Pending != nil {
		fmt.Printf("Apply pending · %ds remaining\n", remaining(view.Pending))
	}
	if f := view.liveFirewall(); f != nil {
		for _, forward := range f.Forwards {
			fmt.Println("Port forward · " + forward.description())
		}
	}
	if view.Ports.Docker != "" {
		fmt.Println("Docker firewall mode:", view.Ports.Docker)
	}
	if view.Ports.Error != "" {
		fmt.Println(view.Ports.Error)
	}
	for _, l := range view.Ports.Listeners {
		fmt.Printf("%s  %s  %s  %s\n", l.Port, l.Addr, l.Owner, l.Access)
	}
	fmt.Println("Host firewall view. Upstream reachability is unknown.")
	return nil
}

func readSavedFirewall() (*firewall, savedFile, error) {
	file, err := readFile(configPath)
	if err != nil {
		return nil, savedFile{}, err
	}
	_, f, _, err := splitConfig(file.Data)
	return f, file, err
}

func commandProposal(command string, args []string, saved *firewall, admin *sshSession, relay relayView) (plan, error) {
	f := firewallProposal(saved, admin, relay)
	p := plan{Firewall: &f}
	switch command {
	case "open":
		if len(args) != 1 {
			return plan{}, errors.New("usage: nwall open PORT")
		}
		service, err := parsePort(args[0])
		if err != nil {
			return plan{}, err
		}
		if saved != nil && (slices.Contains(saved.Ports, service) ||
			slices.ContainsFunc(saved.Relay, func(r relayRule) bool { return r.Enabled && r.service() == service })) {
			return plan{Summary: fmt.Sprintf("%s is already listed in the saved open ports.", service)}, nil
		}
		i := slices.IndexFunc(f.Relay, func(r relayRule) bool { return r.service() == service })
		if i >= 0 {
			f.Relay[i].Enabled = true
		} else {
			f.Ports = append(f.Ports, service)
		}
		p.Summary = "Open " + service.String()
	case "forward":
		if len(args) != 2 || args[1] != "off" && args[1] != "on" {
			return plan{}, errors.New("usage: nwall forward NAME off|on")
		}
		i, err := findForward(f.Forwards, args[0])
		if err != nil {
			return plan{}, err
		}
		forward := &f.Forwards[i]
		off := args[1] == "off"
		if forward.Off == off {
			return plan{Summary: fmt.Sprintf("Port forward %q (%s) is already %s.", forward.name(), forward.Listen, args[1])}, nil
		}
		forward.Off = off
		p.Summary = fmt.Sprintf("Turn port forward %q (%s) %s", forward.name(), forward.Listen, args[1])
	case "nat":
		if len(args) != 2 {
			return plan{}, errors.New("usage: nwall nat LAN WAN")
		}
		f.NAT = natPair{args[0], args[1]}
		p.Summary = "Enable NAT from " + args[0] + " to " + args[1]
	case "ipv6":
		if len(args) != 1 || args[0] != "off" && args[0] != "on" {
			return plan{}, errors.New("usage: nwall ipv6 off|on")
		}
		disabled := args[0] == "off"
		p.IPv6 = &disabled
		p.Summary = "Turn IPv6 " + args[0]
	}
	return p, nil
}

func findForward(forwards []portForward, name string) (int, error) {
	match := -1
	for i, forward := range forwards {
		if strings.EqualFold(forward.name(), name) {
			if match >= 0 {
				return -1, fmt.Errorf("multiple port forwards use %q. Use the listen port and protocol", name)
			}
			match = i
		}
	}
	if match >= 0 {
		return match, nil
	}
	if p, err := parsePort(name); err == nil {
		if i := slices.IndexFunc(forwards, func(f portForward) bool { return f.Listen == p }); i >= 0 {
			return i, nil
		}
	}
	return -1, fmt.Errorf("no port forward matches %q", name)
}

func writePlanPreview(w io.Writer, p plan) {
	fmt.Fprintln(w, p.Summary)
	if p.RelayWarning != "" {
		fmt.Fprintln(w, "  Warning:", p.RelayWarning)
	}
	for _, change := range p.Changes {
		fmt.Fprintln(w, "  "+change)
	}
}

func planCommand(command string, args []string, login loginSession) error {
	saved, config, err := readSavedFirewall()
	if err != nil {
		return err
	}
	relay := inspectRelay()
	proposal, err := commandProposal(command, args, saved, login.ssh, relay)
	if err != nil {
		return err
	}
	if proposal.Firewall == nil {
		fmt.Println(proposal.Summary)
		return nil
	}
	p, err := newPlan(proposal.Firewall, proposal.IPv6, nil, proposal.Summary, login, relay)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(config, p.Before[configPath]) {
		return errors.New("configuration changed while preparing the preview. Try again")
	}
	return runPlanCommand(p, login)
}

func runPlanCommand(p plan, login loginSession) error {
	fmt.Println(sshSessionText(login, nil))
	reader := bufio.NewReader(os.Stdin)
	writePlanPreview(os.Stdout, p)
	for {
		fmt.Print("Apply [y], view changes [d], or cancel [Enter]? ")
		answer, err := answer(reader)
		if err != nil {
			return err
		}
		switch answer {
		case "d":
			fmt.Print(p.diff())
			continue
		case "y":
		default:
			return nil
		}
		break
	}
	state, err := startApply(p, login)
	if err != nil {
		return err
	}
	if state.RequiresSSH {
		fmt.Println("Applied temporarily. Open a new non-loopback SSH login within 60 seconds and run sudo nwall confirm there.")
		return nil
	}
	fmt.Print("Keep the change [y] within 60 seconds, or let it roll back [Enter]? ")
	value, err := answer(reader)
	if err != nil || value != "y" {
		fmt.Println("The change will roll back automatically.")
		return err
	}
	notice, err := confirmApply(login.ssh, p.PVEHost)
	if err != nil {
		return err
	}
	fmt.Println(notice)
	return nil
}

func answer(r *bufio.Reader) (string, error) {
	value, err := r.ReadString('\n')
	if errors.Is(err, io.EOF) && value != "" {
		err = nil
	}
	if errors.Is(err, io.EOF) {
		return "", nil
	}
	return strings.ToLower(strings.TrimSpace(value)), err
}

func install(needsNFT bool) error {
	if !term.IsTerminal(os.Stdin.Fd()) {
		return errors.New("nwall install needs an interactive terminal")
	}
	const target = "/usr/local/bin/nwall"
	if needsNFT {
		if _, err := run(nil, "nft", "--version"); err != nil {
			return errors.New("install Debian's nftables package before deploying nwall")
		}
	}
	binary, err := os.ReadFile("/proc/self/exe")
	if err != nil {
		return err
	}
	fmt.Printf("nwall %s (%s)\nInstall the binary to %s.\n", buildVersion, buildHash, target)
	fmt.Print("Deploy [y/N]? ")
	choice, err := answer(bufio.NewReader(os.Stdin))
	if err != nil || choice != "y" {
		return err
	}
	if err := atomicFile(target, binary, 0755); err != nil {
		return err
	}
	fmt.Println("Installed", target)
	return nil
}

func removeRescueRule() error {
	items, err := nftRules()
	if err != nil {
		return err
	}
	for _, item := range items {
		if r := item.Rule; r != nil && r.Family == "inet" && r.Table == "nwall" &&
			r.Chain == "input" && r.Comment == "nwall current SSH session" {
			_, err := run(nil, "nft", "delete", "rule", "inet", "nwall", "input", "handle", fmt.Sprint(r.Handle))
			return err
		}
	}
	return nil
}

func flush() error {
	return locked(func() error {
		if err := noPending(); err != nil {
			return err
		}
		cfg, err := readFile(configPath)
		if err != nil {
			return err
		}
		if _, err := ownedLive(cfg.Data); err != nil {
			return err
		}
		return nftReplace(nil)
	})
}

func initialize(admin *sshSession) error {
	return locked(func() error {
		if err := noPending(); err != nil {
			return err
		}
		cfg, err := readFile(configPath)
		if err != nil {
			return err
		}
		if _, err := ownedLive(cfg.Data); err != nil {
			return err
		}
		f, rules, err := initializationRules(cfg.Data)
		if err != nil {
			return err
		}
		if f != nil && (f.natEnabled() || len(f.DockerBlocks) != 0) {
			items, err := nftRules()
			if err != nil {
				return err
			}
			var sshPorts []uint16
			if f.needsSSHPorts() {
				sshPorts, err = protectingSSHPorts(admin)
				if err != nil {
					return err
				}
			}
			if err := checkRuntimeFirewall(f, sshPorts, items); err != nil {
				return err
			}
		}
		_, err = run(rules, "nft", "-f", "-")
		return err
	})
}

func initializationRules(config []byte) (*firewall, []byte, error) {
	_, f, _, err := splitConfig(config)
	if f == nil || err != nil {
		return nil, []byte(tableReset), err
	}
	if err := f.validate(); err != nil {
		return nil, nil, err
	}
	return f, []byte(f.render(nil)), nil
}

func temporaryLock(admin *sshSession) error {
	return locked(func() error {
		if err := noPending(); err != nil {
			return err
		}
		before, err := currentFiles()
		if err != nil {
			return err
		}
		if _, err := ownedLive(before[configPath].Data); err != nil {
			return err
		}
		if _, err := keepOriginal(before, nil); err != nil {
			return err
		}
		sshPorts, err := protectingSSHPorts(admin)
		if err != nil {
			return err
		}
		_, err = run(lockRules(sshPorts), "nft", "-f", "-")
		return err
	})
}

func lockRules(sshPorts []uint16) []byte {
	var rules strings.Builder
	const addRule = "add rule inet nwall lock_ingress "
	rules.WriteString("add table inet nwall\n")
	rules.WriteString("add chain inet nwall lock_ingress { type filter hook prerouting priority -150; policy accept; }\n")
	rules.WriteString("flush chain inet nwall lock_ingress\n")
	rules.WriteString(addRule + "iifname \"lo\" accept\n")
	if len(sshPorts) > 0 {
		ports := make([]string, 0, len(sshPorts))
		for _, number := range slices.Compact(slices.Sorted(slices.Values(sshPorts))) {
			ports = append(ports, fmt.Sprint(number))
		}
		fmt.Fprintf(&rules, addRule+"fib daddr type local tcp dport { %s } ct direction original ct state established accept\n", strings.Join(ports, ", "))
	}
	rules.WriteString(addRule + "ct direction reply ct state established,related accept\n")
	rules.WriteString(addRule + "meta l4proto ipv6-icmp icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem, nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept\n")
	rules.WriteString(addRule + "fib daddr type local drop comment \"nwall temporary lock\"\n")
	return []byte(rules.String())
}

func sourceName(source netip.Prefix) string {
	if source.IsValid() {
		return source.String()
	}
	return "any source"
}

func portsText(ports []port) string {
	if len(ports) == 0 {
		return "none"
	}
	var values []string
	for _, p := range ports {
		values = append(values, p.String())
	}
	return strings.Join(values, ", ")
}

func forwardsText(forwards []portForward) string {
	if len(forwards) == 0 {
		return "none"
	}
	var values []string
	for _, f := range forwards {
		values = append(values, f.description())
	}
	return strings.Join(values, ", ")
}

func (f portForward) description() string {
	return fmt.Sprintf("%s · %s → %s · %s", terminalText(f.name()), f.Listen, f.Target, onOff(!f.Off))
}

func configDiff(before, after []byte) string {
	diff := udiff.Unified("current nftables.conf", "proposed nftables.conf", string(before), string(after))
	if diff == "" {
		return "The nftables file is unchanged.\n"
	}
	return diff
}
