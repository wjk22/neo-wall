package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestManagedConfigAndOriginal(t *testing.T) {
	original := []byte("#!/usr/sbin/nft -f\nflush ruleset; # shipped default\n" +
		"table inet filter { chain input { type filter hook input priority filter; policy accept; } }\n")
	safe, err := sanitizeConfig(original, true)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(safe, []byte("flush ruleset")) || !bytes.Contains(safe, []byte("table inet filter")) {
		t.Fatalf("unexpected active text: %s", safe)
	}
	if _, err := sanitizeConfig(original, false); err == nil {
		t.Fatal("init accepted a global flush")
	}
	f := defaults(22)
	f.SSHSource = netip.MustParsePrefix("192.0.2.0/24")
	f.Ports = []port{{"tcp", 443}}
	f.Forwards = []portForward{{Listen: port{"tcp", 8443}, Target: netip.MustParseAddrPort("192.0.2.10:443")}}
	f.NAT = natPair{"lan0", "wan0"}
	block, err := managed(&f)
	if err != nil {
		t.Fatal(err)
	}
	cfg := activeConfig(safe, block)
	foreign, got, owned, err := splitConfig(cfg)
	if err != nil || !owned || !bytes.Equal(foreign, safe) || got.NAT != f.NAT || got.SSHSource != f.SSHSource {
		t.Fatalf("roundtrip failed: %v, %#v, %v", err, got, owned)
	}
	cfg = bytes.Replace(cfg, []byte("iifname \"lo\""), []byte("iifname \"wrong\""), 1)
	if _, _, _, err := splitConfig(cfg); err == nil {
		t.Fatal("manual edits inside the managed block disappeared")
	}
}

func TestManagedBlockDigest(t *testing.T) {
	f := defaults(22)
	block, err := managed(&f)
	if err != nil {
		t.Fatal(err)
	}
	marker, rest, _ := bytes.Cut(block, []byte("\n"))
	body := rest[:len(rest)-len(blockEnd)]
	if want := fmt.Sprintf("# BEGIN NWALL sha256=%x", sha256.Sum256(body)); string(marker) != want {
		t.Fatalf("begin marker = %q, want %q", marker, want)
	}
	for name, edited := range map[string][]byte{
		"settings": bytes.Replace(block, []byte(`"SSHPort":22`), []byte(`"SSHPort":2222`), 1),
		"rules":    bytes.Replace(block, []byte(`iifname "lo"`), []byte(`iifname "eth0"`), 1),
	} {
		t.Run(name, func(t *testing.T) {
			_, _, _, err := splitConfig(edited)
			if err == nil || !strings.Contains(err.Error(), "was edited") {
				t.Fatalf("edited body was accepted: %v", err)
			}
		})
	}

	// A past renderer can emit different bytes for the same settings.
	olderBody := string(bytes.Replace(body, []byte("table inet nwall {\n"), []byte("table inet nwall {\n\t# Older render\n"), 1))
	foreign := []byte("# local rules\n")
	oldBlock := sealBlock(olderBody)
	config := activeConfig(foreign, oldBlock)
	config = append(config, []byte("# trailing foreign comment\n")...)
	gotForeign, got, owned, err := splitConfig(config)
	if err != nil || !owned || got == nil || got.SSHPort != f.SSHPort ||
		string(gotForeign) != "# local rules\n# trailing foreign comment\n" {
		t.Fatalf("past render failed to load: %q, %+v, owned=%t, err=%v", gotForeign, got, owned, err)
	}
	if _, _, _, err := splitConfig([]byte(blockStart + "\n" + olderBody + blockEnd)); err == nil || !strings.Contains(err.Error(), "SHA-256") {
		t.Fatalf("unsealed block was accepted: %v", err)
	}
	empty, err := managed(nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, got, owned, err := splitConfig(empty); err != nil || !owned || got != nil {
		t.Fatalf("sealed empty block: %+v, owned=%t, err=%v", got, owned, err)
	}
}

func TestForeignForwardPolicy(t *testing.T) {
	items := []nftItem{
		{Chain: &nftChain{Family: "ip", Table: "filter", Name: "DOCKER-USER"}},
		{Chain: &nftChain{Family: "ip", Table: "filter", Name: "FORWARD", Hook: "forward", Policy: "drop"}},
	}
	if got := checkForwardPath(items); got == nil ||
		!strings.Contains(got.Error(), "Docker's FORWARD policy is DROP") ||
		!strings.Contains(got.Error(), "ip-forward-no-drop") ||
		strings.Contains(got.Error(), "DOCKER-USER") {
		t.Fatalf("incorrect Docker policy guidance: %v", got)
	}
	items[1].Chain.Policy = "accept"
	if err := checkForwardPath(items); err != nil {
		t.Fatal(err)
	}
}

func TestHostVerdicts(t *testing.T) {
	var rules []nftItem
	err := json.Unmarshal([]byte(`[
		{"chain":{"family":"inet","table":"nwall","name":"input","hook":"input","policy":"drop"}},
		{"rule":{"family":"inet","table":"nwall","chain":"input","expr":[{"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"lo"}},{"accept":null}]}},
		{"rule":{"family":"inet","table":"nwall","chain":"input","comment":"web","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":443}},{"accept":null}]}},
		{"rule":{"family":"inet","table":"nwall","chain":"input","comment":"SSH","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":"192.0.2.9"}},{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":22}},{"accept":null}]}}
	]`), &rules)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		num       uint16
		addr      string
		published bool
		want      string
	}{
		{443, "0.0.0.0", false, "Allowed by host firewall"},
		{22, "0.0.0.0", false, "Conditional host access"},
		{9100, "0.0.0.0", false, "Blocked"},
		{5432, "127.0.0.1", false, "Local only"},
		{8000, "0.0.0.0", true, "Docker published"},
	} {
		l := listener{Port: port{"tcp", test.num}, Addr: netip.MustParseAddr(test.addr), Published: test.published}
		got, why := access(l, indexRules(rules))
		if got != test.want {
			t.Errorf("%d: got %q (%s), want %q", test.num, got, why, test.want)
		}
	}
	rules = append(rules, nftItem{Chain: &nftChain{Family: "ip", Table: "foreign", Name: "input", Hook: "input", Policy: "drop"}})
	got, why := access(listener{Port: port{"tcp", 443}, Addr: netip.IPv4Unspecified()}, indexRules(rules))
	if got != "Blocked" {
		t.Fatalf("a foreign drop still allows 443: %s (%s)", got, why)
	}
}

func TestNamespaceRules(t *testing.T) {
	if os.Getenv("NWALL_TEST_NETNS") != "1" {
		t.Skip("set NWALL_TEST_NETNS=1 to run nft in a fresh network namespace")
	}
	f := defaults(22)
	f.Ports = []port{{"tcp", 443}, {"udp", 1234}}
	f.Forwards = []portForward{
		{Listen: port{"tcp", 8443}, Target: netip.MustParseAddrPort("192.0.2.10:443"), Name: "HTTPS - lab_1.2"},
		{Listen: port{"udp", 5343}, Target: netip.MustParseAddrPort("192.0.2.11:443")},
		{Listen: port{"udp", 5344}, Target: netip.MustParseAddrPort("192.0.2.11:443"), Name: "Disabled", Off: true},
	}
	f.NAT = natPair{"lan0", "wan0"}
	dir := t.TempDir()
	path := dir + "/test.nft"
	block, err := managed(&f)
	if err != nil {
		t.Fatal(err)
	}
	cfg := activeConfig([]byte("flush ruleset\nflush table ip docker-bridges\ndelete table inet fail2ban\n"), block)
	_, rules, err := initializationRules(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, rules, 0600); err != nil {
		t.Fatal(err)
	}
	lock := dir + "/lock.nft"
	if err := os.WriteFile(lock, lockRules([]uint16{22, 2222}), 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("unshare", "-Urn", "sh", "-euc", `
		nft add table ip unrelated
		nft add table ip docker-bridges
		nft add chain ip docker-bridges sentinel
		nft add table inet fail2ban
		nft -f "$2"
		nft list chain inet nwall lock_ingress >/dev/null
		nft -f "$1"
		nft -f "$1"
		nft list table ip unrelated >/dev/null
		nft list chain ip docker-bridges sentinel >/dev/null
		nft list table inet fail2ban >/dev/null
		before=$(nft -a list table inet nwall)
		nft -f "$2"
		nft -f "$2"
		test "$(nft list chain inet nwall lock_ingress | grep -c 'nwall temporary lock')" -eq 1
		nft flush chain inet nwall lock_ingress
		nft delete chain inet nwall lock_ingress
		after=$(nft -a list table inet nwall)
		if test "$after" != "$before"; then
			printf 'Lock changed existing rules or handles:\n%s\nAfter lock:\n%s\n' "$before" "$after" >&2
			exit 1
		fi
		nft -f "$2"
		nft -f "$1"
		test "$(nft list table inet nwall | grep -c lock_ingress)" -eq 0
		nft list table inet nwall
	`, "nwall-test", path, lock)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("isolated reload: %v\n%s", err, out)
	}
	for _, rule := range []string{"ct original proto-dst 8443 accept", "ct original proto-dst 5343 accept", "ct state new drop", "masquerade"} {
		if !bytes.Contains(out, []byte(rule)) {
			t.Fatalf("missing NAT rule %q: %s", rule, out)
		}
	}
	if bytes.Count(out, []byte(`comment "HTTPS - lab_1.2"`)) != 2 || bytes.Contains(out, []byte("5344")) {
		t.Fatalf("wrong rules for enabled and disabled forwards: %s", out)
	}
}

func TestSSHConfirmationRequiresNewTransport(t *testing.T) {
	old := sshSession{Local: netip.MustParseAddrPort("192.0.2.1:22"),
		Peer: netip.MustParseAddrPort("192.0.2.2:40000"), Inode: "1000", Started: 50}
	p := pending{RequiresSSH: true, ReadyTicks: 100, Session: &old}
	if canConfirm(&p, nil) || canConfirm(&p, &old) {
		t.Fatal("an existing or local session can confirm SSH access")
	}
	next := old
	next.Started, next.Inode = 150, "1001"
	if canConfirm(&p, &next) {
		t.Fatal("a second channel on the same connection can confirm")
	}
	next.Peer = netip.MustParseAddrPort("192.0.2.2:40001")
	if !canConfirm(&p, &next) {
		t.Fatal("a fresh connection cannot confirm")
	}
	for _, peer := range []string{"127.0.0.2:40001", "[::1]:40001", "[::ffff:127.0.0.1]:40001"} {
		next.Peer = netip.MustParseAddrPort(peer)
		if canConfirm(&p, &next) {
			t.Errorf("a fresh loopback connection from %s can confirm", peer)
		}
	}
	if canConfirm(&pending{}, &next) || !canConfirm(&pending{}, nil) ||
		!strings.Contains(confirmationNotice(&pending{}, nil), "SSH was not tested") {
		t.Fatal("console confirmation or its SSH notice is wrong")
	}
}

func TestWildcardIgnoresDockerContainerDestinations(t *testing.T) {
	var rules []nftItem
	err := json.Unmarshal([]byte(`[
		{"chain":{"family":"ip","table":"docker-bridges","name":"raw-PREROUTING","hook":"prerouting","type":"filter","policy":"accept"}},
		{"rule":{"family":"ip","table":"docker-bridges","chain":"raw-PREROUTING","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"daddr"}},"right":"172.17.0.2"}},{"drop":null}]}},
		{"chain":{"family":"ip","table":"filter","name":"input","hook":"input","policy":"drop"}},
		{"rule":{"family":"ip","table":"filter","chain":"input","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":443}},{"accept":null}]}}
	]`), &rules)
	if err != nil {
		t.Fatal(err)
	}
	index := indexRules(rules)
	index.Local = []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("172.17.0.1")}
	got, why := access(listener{Port: port{"tcp", 443}, Addr: netip.IPv4Unspecified()}, index)
	if got != "Allowed by host firewall" {
		t.Fatalf("Docker's container-only rule affected a wildcard listener: %s (%s)", got, why)
	}
}
