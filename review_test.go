package main

import (
	"bytes"
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestSSHTransportWithTunnels(t *testing.T) {
	for _, path := range []string{"/usr/sbin/sshd", "/usr/lib/openssh/sshd-session", "/usr/lib/openssh/sshd-auth"} {
		if !sshExecutable(path + " (deleted)") {
			t.Errorf("upgraded executable %s was rejected", path)
		}
	}
	if sshExecutable("/tmp/sshd-session (deleted)") {
		t.Fatal("untrusted executable matched OpenSSH")
	}
	sockets := []socket{
		{Protocol: "tcp", Inode: "transport", State: "01", Local: netip.MustParseAddrPort("192.0.2.1:2222"), Peer: netip.MustParseAddrPort("192.0.2.2:40000")},
		{Protocol: "tcp", Inode: "tunnel", State: "01", Local: netip.MustParseAddrPort("127.0.0.1:54000"), Peer: netip.MustParseAddrPort("127.0.0.1:22")},
	}
	for name, processes := range map[string][]sshProcess{
		"stdin":   {{200, "transport", []string{"tunnel", "transport"}}, {100, "", []string{"transport", "tunnel"}}},
		"monitor": {{200, "", []string{"tunnel", "transport"}}, {100, "", []string{"transport"}}},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := selectSSHTransport(processes, sockets, nil)
			if err != nil || got.Inode != "transport" || got.Started != 100 || got.Local.Port() != 2222 {
				t.Fatalf("transport misidentified: session=%+v err=%v", got, err)
			}
		})
	}
	processes := []sshProcess{{200, "", []string{"tunnel", "transport"}}}
	if _, err := selectSSHTransport(processes, sockets, nil); !errors.Is(err, errAmbiguousSSH) {
		t.Fatal("ambiguous socket was accepted as an SSH transport")
	}
	if got, err := selectSSHTransport(processes, sockets, []uint16{2222}); err != nil || got.Inode != "transport" {
		t.Fatalf("the observed SSH listener did not disambiguate the transport: %+v %v", got, err)
	}
}

func TestRecoveryCommandsAllowUncertainSSH(t *testing.T) {
	for _, command := range []string{"status", "flush", "init", "lock"} {
		if !allowsUncertainSSH(command) {
			t.Errorf("%s refused a recovery operation on uncertain SSH detection", command)
		}
	}
	if sshSessionText(nil, errors.New("unverified transport")) != "SSH session could not be verified." {
		t.Fatal("uncertainty was reported as a verified console")
	}
}

func TestLockWithoutSessionPreservesEstablishedSSH(t *testing.T) {
	ports := socketActivatedSSHPorts("Listen=[::]:2222 (Stream) 127.0.0.1:3333 (Stream)\nActiveState=active\n",
		map[string]uint16{"listener": 2222})
	rules := string(lockRules(nil, append(ports, 22, 22)))
	rescue := "tcp dport { 22, 2222 } ct direction original ct state established accept"
	if !strings.Contains(rules, rescue) || strings.Contains(rules, "3333") ||
		strings.Index(rules, rescue) > strings.Index(rules, "fib daddr type local drop") {
		t.Fatalf("lock lost or opened SSH connections:\n%s", rules)
	}
}

func reviewForward(protocol string, number uint16, target string) portForward {
	return portForward{port{protocol, number}, netip.MustParseAddrPort(target)}
}

func TestForwardRestrictions(t *testing.T) {
	base := defaults(22)
	base.SSH = false
	nat := base
	nat.NAT = natPair{"lan0", "wan0"}
	ok := reviewForward("tcp", 2222, "192.0.2.3:22")
	inactive := base
	inactive.Forwards = []portForward{ok}
	if err := inactive.validate(); err == nil || !strings.Contains(err.Error(), "NAT") {
		t.Fatalf("forward without NAT: %v", err)
	}
	for _, addr := range []string{"[2001:db8::2]:22", "[::ffff:192.0.2.3]:22"} {
		candidate := nat
		candidate.Forwards = []portForward{reviewForward("tcp", 2222, addr)}
		if err := candidate.validate(); err == nil || !strings.Contains(err.Error(), "IPv4") {
			t.Fatalf("accepted non-IPv4 target %s: %v", addr, err)
		}
	}
	nat.Forwards = []portForward{ok}
	nat.Ports = []port{{"tcp", 2222}}
	if err := nat.validate(); err == nil || !strings.Contains(err.Error(), "open port") {
		t.Fatalf("forward collision with an open port: %v", err)
	}
	nat.Ports = []port{{"udp", 2222}}
	if err := nat.validate(); err != nil {
		t.Fatal(err)
	}
	if err := nat.checkForwardBindings([]uint16{22, 2222}, nil); err == nil || !strings.Contains(err.Error(), "sshd listener") {
		t.Fatalf("forward collision missed with SSH switch off: %v", err)
	}
	docker := []dockerContainer{{Ports: []dockerPort{{IP: "0.0.0.0", PublicPort: 2222, Type: "tcp"}}}}
	if err := nat.checkForwardBindings([]uint16{22}, docker); err == nil || !strings.Contains(err.Error(), "Docker published") {
		t.Fatalf("forward collision missed with Docker: %v", err)
	}
	docker[0].Ports[0].Type = "udp"
	if err := nat.checkForwardBindings([]uint16{22}, docker); err != nil {
		t.Fatal(err)
	}
}

func TestTouchesSSHIncludesActualListenersAndForwards(t *testing.T) {
	base := defaults(22)
	ports := []uint16{2022, 2222}
	next := base
	next.Ports = []port{{"tcp", 2222}}
	if !next.touchesSSH(base, ports) || !base.touchesSSH(next, ports) {
		t.Fatal("adding or removing a real SSH listener's generic open rule did not count")
	}
	next = base
	next.Forwards = []portForward{reviewForward("tcp", 2022, "192.0.2.3:22")}
	if !next.touchesSSH(base, ports) || !base.touchesSSH(next, ports) {
		t.Fatal("adding or removing an SSH port forward did not count")
	}
	changed := next
	changed.Forwards = []portForward{reviewForward("tcp", 2022, "192.0.2.4:22")}
	if !changed.touchesSSH(next, ports) {
		t.Fatal("moving an SSH port forward did not count")
	}
	changed.Forwards = []portForward{reviewForward("udp", 2022, "192.0.2.4:22")}
	if changed.touchesSSH(base, ports) {
		t.Fatal("an unrelated UDP forward was classified as SSH")
	}
}

func TestLegacyBlockCanBeReadButIPv6ForwardCannotBeLoaded(t *testing.T) {
	f := defaults(22)
	f.NAT = natPair{"lan0", "wan0"}
	f.Forwards = []portForward{reviewForward("tcp", 8443, "192.0.2.3:443")}
	oldBlock, err := managedBlock(&f, true)
	if err != nil {
		t.Fatal(err)
	}
	_, script, err := initializationRules(oldBlock)
	if err != nil || !bytes.Contains(script, []byte(`meta nfproto ipv4 iifname "wan0" oifname "lan0" ct state new drop`)) {
		t.Fatalf("legacy IPv4 rules did not reload with an IPv4-only forwarding filter: %v\n%s", err, script)
	}
	f.Forwards = []portForward{reviewForward("tcp", 8443, "[2001:db8::2]:443")}
	oldBlock, err = managedBlock(&f, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, parsed, owned, err := splitConfig(oldBlock); err != nil || !owned || parsed == nil {
		t.Fatalf("legacy block must still be readable to remove its IPv6 forward: %v", err)
	}
	if _, _, err := initializationRules(oldBlock); err == nil || !strings.Contains(err.Error(), "IPv4") {
		t.Fatalf("legacy IPv6 forward was enabled: %v", err)
	}
	key := ipv6Conf + "all/forwarding"
	oldFile := savedFile{true, 0644, []byte("net.ipv4.ip_forward = 1\nnet.ipv6.conf.all.forwarding = 1\n")}
	if got := withoutIPv6Forwarding(oldFile); string(got.Data) != "net.ipv4.ip_forward = 1\n" {
		t.Fatalf("IPv6 forwarding stayed in the boot settings: %q", got.Data)
	}
	entry := historyEntry{Tuning: tuning{ipForward: "0", key: "1"}}
	got, err := proposedTuning(plan{Restore: &entry}, tuning{ipForward: "1", key: "0"}, entry, false)
	if err != nil || got[key] != "0" {
		t.Fatalf("restore tried to change IPv6 forwarding: %+v %v", got, err)
	}
}

func TestFlushFamilyRemovedWithCommand(t *testing.T) {
	input := []byte("# leave this\nflush ruleset ip; table ip clear { }\nflush ruleset ip6 # keep\nflush ruleset bridge\n")
	want := []byte("# leave this\n table ip clear { }\n # keep\n\n")
	got, err := sanitizeConfig(input, true)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("partial flush left in boot file: %q %v", got, err)
	}
}

func TestRestoreOriginalAndHistoricalForeignDrift(t *testing.T) {
	f := defaults(22)
	block, err := managed(&f)
	if err != nil {
		t.Fatal(err)
	}
	foreign := []byte("table ip filter {}\n")
	current := savedFile{true, 0644, activeConfig(foreign, block)}
	original := savedFile{true, 0600, []byte("#!/usr/sbin/nft -f\nflush ruleset ip\ntable ip original {}")}
	entry := historyEntry{ID: "original", Files: files{configPath: original}}
	p, err := planBootFile(current, nil, &entry)
	if err != nil || p.next != nil || p.file.Mode != original.Mode || !bytes.Equal(p.file.Data, original.Data) {
		t.Fatalf("original boot file was altered or its managed rules would stay active: %#v %v", p, err)
	}
	if _, script, err := initializationRules(p.file.Data); err != nil || string(script) != tableReset {
		t.Fatalf("init of original would replay foreign rules: %q %v", script, err)
	}
	entry.Files[configPath] = savedFile{}
	if p, err := planBootFile(current, nil, &entry); err != nil || p.file.Present {
		t.Fatal("restoring an originally absent boot file created one")
	}
	entry.ID = "earlier"
	entry.Files[configPath] = savedFile{true, 0644, activeConfig([]byte("table ip changed {}\n"), block)}
	if _, err := planBootFile(current, nil, &entry); err == nil || !strings.Contains(err.Error(), "non-nwall part") {
		t.Fatalf("foreign drift was not refused: %v", err)
	}
	entry.Files[configPath] = current
	if p, err := planBootFile(current, nil, &entry); err != nil || !bytes.Equal(p.file.Data, current.Data) {
		t.Fatalf("unchanged foreign content could not be restored: %v", err)
	}
}

func TestStaticIPv6BlocksIPv6Off(t *testing.T) {
	dynamic := []byte(`[{"ifname":"enp1s0","addr_info":[{"family":"inet6","local":"2001:db8::1","prefixlen":64,"scope":"global","dynamic":true},{"family":"inet6","local":"fe80::1","prefixlen":64,"scope":"link"}]}]`)
	if err := checkStaticIPv6(dynamic); err != nil {
		t.Fatal(err)
	}
	static := bytes.Replace(dynamic, []byte(`,"dynamic":true`), nil, 1)
	if err := checkStaticIPv6(static); err == nil || !strings.Contains(err.Error(), "enp1s0 2001:db8::1/64") {
		t.Fatalf("a global static IPv6 address did not block the disable: %v", err)
	}
	if !ipv6Disabling(tuning{ipv6Conf + "enp1s0" + ipv6Disable: "0"},
		tuning{ipv6Conf + "enp1s0" + ipv6Disable: "1"}) {
		t.Fatal("a History restore that disables IPv6 on an interface evades the safety check")
	}
}

func TestInlineRollbackStopsTimer(t *testing.T) {
	if os.Getenv("NWALL_ROLLBACK_HELPER") == "1" {
		for _, kind := range []string{"mnt", "net"} {
			ns, err := os.Readlink("/proc/self/ns/" + kind)
			parent := os.Getenv("NWALL_PARENT_" + strings.ToUpper(kind))
			if err != nil || parent == "" || ns == parent {
				t.Fatalf("rollback test needs a separate %s namespace", kind)
			}
		}
		testRollbackInNamespace(t)
		return
	}
	if os.Getenv("NWALL_TEST_NETNS") != "1" {
		t.Skip("set NWALL_TEST_NETNS=1 to run rollback with isolated config and network namespaces")
	}
	work := t.TempDir()
	systemctl := []byte("#!/bin/sh\nprintf '%s\\n' \"$*\" > \"$NWALL_TEST_TIMER_LOG\"\n")
	if err := os.WriteFile(filepath.Join(work, "systemctl"), systemctl, 0700); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("unshare", "-Urnm", "sh", "-euc", `
		mount -t tmpfs tmpfs /etc
		mount -t tmpfs tmpfs /run
		exec "$1" -test.run '^TestInlineRollbackStopsTimer$' -test.v
	`, "nwall-test", os.Args[0])
	cmd.Env = append(os.Environ(),
		"PATH="+work+":"+os.Getenv("PATH"), "NWALL_ROLLBACK_HELPER=1",
		"NWALL_TEST_TIMER_LOG="+filepath.Join(work, "timer.log"))
	for _, kind := range []string{"mnt", "net"} {
		ns, err := os.Readlink("/proc/self/ns/" + kind)
		if err != nil {
			t.Fatal(err)
		}
		cmd.Env = append(cmd.Env, "NWALL_PARENT_"+strings.ToUpper(kind)+"="+ns)
	}
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("isolated rollback: %v\n%s", err, output)
	}
}

func testRollbackInNamespace(t *testing.T) {
	if err := privateDir(runPath); err != nil {
		t.Fatal(err)
	}
	for i, phase := range []string{"apply", "confirm"} {
		t.Run(phase, func(t *testing.T) {
			id := []string{"20261201T000000.000000000Z", "20261201T000001.000000000Z"}[i]
			old := savedFile{true, 0600, []byte("# previous boot config\n")}
			next := savedFile{true, 0600, []byte("# changed boot config\n")}
			p := &pending{ID: id, Before: files{configPath: old}, After: files{configPath: next},
				WritingDisk: phase == "confirm"}
			if p.WritingDisk {
				if err := next.write(configPath); err != nil {
					t.Fatal(err)
				}
			}
			if err := writeHistory(historyEntry{ID: id, Status: "pending"}); err != nil {
				t.Fatal(err)
			}
			if err := saveJSON(pendingPath, p); err != nil {
				t.Fatal(err)
			}
			if err := rollbackLocked(p); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(pendingPath); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("rollback still pending: %v", err)
			}
			log, err := os.ReadFile(os.Getenv("NWALL_TEST_TIMER_LOG"))
			if err != nil || string(log) != "stop "+rollbackUnit(id)+".timer\n" {
				t.Fatalf("rollback did not stop its timer: %q %v", log, err)
			}
			if p.WritingDisk {
				if text, err := os.ReadFile(configPath); err != nil || !bytes.Equal(text, old.Data) {
					t.Fatalf("rollback did not restore the previous boot config: %q %v", text, err)
				}
			}
		})
	}
}
