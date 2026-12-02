package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
)

type pveScope int

const (
	pveCluster pveScope = iota
	pveNode
	pvePortComment = "nwall open port"
	pveEmptyDigest = "da39a3ee5e6b4b0d3255bfef95601890afd80709"
)

var errPVEChanged = errors.New("Proxmox firewall changed outside nwall")

func (s pveScope) label(node string) string {
	if s == pveCluster {
		return "Cluster-wide"
	}
	return "This node (" + terminalText(node) + ")"
}

func (s pveScope) file(node string) string {
	if s == pveCluster {
		return filepath.Join(pveMount, "firewall", "cluster.fw")
	}
	return filepath.Join(pveMount, "nodes", node, "host.fw")
}

func (s pveScope) endpoint(node string) string {
	if s == pveCluster {
		return "/cluster/firewall"
	}
	return "/nodes/" + node + "/firewall"
}

type pveFiles struct {
	Node  string
	Files [2]savedFile
}

func readPVEFiles() (pveFiles, error) {
	m, err := writablePVEMembership()
	if err != nil {
		return pveFiles{}, err
	}
	out := pveFiles{Node: m.Node}
	for _, scope := range []pveScope{pveCluster, pveNode} {
		out.Files[scope], err = readFile(scope.file(m.Node))
		if err != nil {
			return pveFiles{}, err
		}
	}
	return out, nil
}

type pveEdit struct {
	Scope    pveScope
	Option   string
	Value    string // Empty removes an explicit option and restores its default.
	Port     port
	Remove   bool
	RuleStep pveRuleStep
	Position int
}

type pveRuleStep int

const (
	pveCreatePort pveRuleStep = iota + 1
	pveMovePort
	pveEnablePort
	pveDisablePort
	pveDeletePort
	pveLastPosition = -1
)

func (e pveEdit) label(node string) string {
	scope := e.Scope.label(node) + " · "
	switch e.Option {
	case "enable":
		return scope + "Firewall " + onOff(pveFirewallEnabled(e.Value))
	case "policy_in":
		return scope + "Default input policy " + e.Value
	}
	if e.Remove {
		return scope + "Close " + e.Port.String() + " by disabling its nwall rule"
	}
	return scope + "Open " + e.Port.String() + " after the existing rules"
}

type pvePlan struct {
	Before pveFiles
	Edits  []pveEdit
}

type pveTrial struct {
	Expected pveFiles
	Undo     []pveEdit
	InFlight *pveInFlight `json:",omitempty"`
}

type pveInFlight struct {
	Edit, Inverse pveEdit
	Rollback      bool
	Options       map[string]any
	Rules         []map[string]any
}

type pveAPIState struct {
	Options                  map[string]any
	Rules                    []map[string]any
	OptionDigest, RuleDigest string
}

func getPVE(endpoint string, out any) error {
	data, err := run(nil, "pvesh", "get", endpoint, "--output-format", "json")
	if err != nil {
		return err
	}
	return json.Unmarshal(data, out)
}

func readPVEAPI(scope pveScope, expected pveFiles) (pveAPIState, error) {
	var out pveAPIState
	endpoint := scope.endpoint(expected.Node)
	if err := getPVE(endpoint+"/options", &out.Options); err != nil {
		return out, err
	}
	if err := getPVE(endpoint+"/rules", &out.Rules); err != nil {
		return out, err
	}
	out.OptionDigest, _ = out.Options["digest"].(string)
	delete(out.Options, "digest")
	out.RuleDigest = pveEmptyDigest
	for i, rule := range out.Rules {
		digest, _ := rule["digest"].(string)
		position, ok := rule["pos"].(float64)
		if digest == "" || i > 0 && digest != out.RuleDigest || !ok || position != float64(i) {
			return out, errors.New("Proxmox did not return a consistent rule list")
		}
		out.RuleDigest = digest
		delete(rule, "digest")
		delete(rule, "pos")
	}
	if out.OptionDigest == "" {
		return out, errors.New("Proxmox did not return the options digest")
	}
	return out, checkPVEState(expected)
}

func checkPVEState(expected pveFiles) error {
	current, err := readPVEFiles()
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(current, expected) {
		return errPVEChanged
	}
	return nil
}

func pvePortRule(service port, enabled bool) map[string]any {
	enable := float64(0)
	if enabled {
		enable = 1
	}
	return map[string]any{"action": "ACCEPT", "type": "in", "proto": service.Protocol,
		"dport": strconv.Itoa(int(service.Number)), "enable": enable, "comment": pvePortComment}
}

func (e pveEdit) project(state *pveAPIState, node string) ([]string, pveEdit, error) {
	endpoint := e.Scope.endpoint(node)
	undo := e
	if e.Option != "" {
		if e.Option != "enable" && (e.Scope != pveCluster || e.Option != "policy_in") {
			return nil, undo, errors.New("unsupported Proxmox firewall option")
		}
		old, present := state.Options[e.Option]
		undo.Value = ""
		if present {
			undo.Value = fmt.Sprint(old)
		}
		if undo.Value == e.Value {
			return nil, undo, nil
		}
		args := []string{"set", endpoint + "/options", "--digest", state.OptionDigest}
		if e.Value == "" {
			delete(state.Options, e.Option)
			return append(args, "--delete", e.Option), undo, nil
		}
		switch e.Option {
		case "enable":
			enable, err := strconv.Atoi(e.Value)
			if err != nil || enable < 0 {
				return nil, undo, errors.New("invalid Proxmox firewall switch")
			}
			state.Options[e.Option] = float64(enable)
		case "policy_in":
			if !slices.Contains([]string{"ACCEPT", "DROP", "REJECT"}, e.Value) {
				return nil, undo, errors.New("invalid Proxmox input policy")
			}
			state.Options[e.Option] = e.Value
		}
		return append(args, "--"+e.Option, e.Value), undo, nil
	}

	on, off := pvePortRule(e.Port, true), pvePortRule(e.Port, false)
	index := -1
	var enabled bool
	for i, item := range state.Rules {
		isOn := reflect.DeepEqual(item, on)
		if isOn || reflect.DeepEqual(item, off) {
			if index >= 0 {
				return nil, undo, errors.New("more than one matching nwall rule exists")
			}
			index, enabled = i, isOn
		}
	}
	if e.RuleStep == pveCreatePort {
		if index >= 0 {
			return nil, undo, nil
		}
		// Proxmox always prepends new rules. Install disabled, move behind
		// existing rules with their digest, then enable in a separate step.
		undo.RuleStep = pveDeletePort
		state.Rules = slices.Insert(state.Rules, 0, off)
		return []string{"create", endpoint + "/rules", "--digest", state.RuleDigest,
			"--type", "in", "--action", "ACCEPT", "--enable", "0", "--proto", e.Port.Protocol,
			"--dport", strconv.Itoa(int(e.Port.Number)), "--comment", pvePortComment}, undo, nil
	}
	if index < 0 {
		return nil, undo, errors.New("the nwall port rule is missing or has been edited")
	}
	path := endpoint + "/rules/" + strconv.Itoa(index)
	args := []string{"set", path, "--digest", state.RuleDigest}
	switch e.RuleStep {
	case pveMovePort:
		dest := e.Position
		if dest == pveLastPosition {
			dest = len(state.Rules) - 1
		}
		if dest < 0 || dest >= len(state.Rules) {
			return nil, undo, errors.New("the Proxmox rule position is unavailable")
		}
		if enabled || dest == index {
			return nil, undo, nil
		}
		undo.Position = index
		state.Rules = slices.Insert(slices.Delete(state.Rules, index, index+1), dest, off)
		// moveto refers to a slot in the list before removing the rule.
		if dest > index {
			dest++
		}
		return append(args, "--moveto", strconv.Itoa(dest)), undo, nil
	case pveEnablePort:
		if enabled {
			return nil, undo, nil
		}
		undo.RuleStep = pveDisablePort
		state.Rules[index] = on
		return append(args, "--enable", "1"), undo, nil
	case pveDisablePort:
		if !enabled {
			return nil, undo, nil
		}
		undo.RuleStep = pveEnablePort
		state.Rules[index] = off
		return append(args, "--enable", "0"), undo, nil
	case pveDeletePort:
		if enabled || index != 0 {
			return nil, undo, errors.New("the trial port rule is not disabled at its creation position")
		}
		undo.RuleStep = pveCreatePort
		state.Rules = slices.Delete(state.Rules, index, index+1)
		return []string{"delete", path, "--digest", state.RuleDigest}, undo, nil
	}
	return nil, undo, errors.New("invalid Proxmox port operation")
}

type pveFileContent struct {
	Other        []string
	Options      int
	Rules        int
	HasExtraText bool
}

// Proxmox serializes the files from parsed configuration. Count the managed
// rows as well as comparing their API values, so recovery does not claim
// extra text that the API parser could have ignored.
func pveContents(file savedFile) pveFileContent {
	var content pveFileContent
	section := ""
	for _, line := range strings.Split(string(file.Data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "#") {
			content.HasExtraText = true
			continue
		}
		if strings.HasPrefix(line, "[") {
			name, _, comment := strings.Cut(line, "#")
			section = strings.ToLower(strings.TrimSpace(name))
			switch section {
			case "[options]", "[rules]":
				content.HasExtraText = content.HasExtraText || comment
				continue
			}
		}
		switch section {
		case "[options]":
			content.Options++
			content.HasExtraText = content.HasExtraText || strings.Contains(line, "#")
		case "[rules]":
			content.Rules++
		default:
			content.Other = append(content.Other, line)
		}
	}
	return content
}

func (p *pending) savePVETrial(trial pveTrial) error {
	next := *p
	next.PVE = &trial
	if err := next.save(); err != nil {
		return err
	}
	*p.PVE = trial
	return nil
}

// resolve accepts the exact pre-write snapshot or the projected API state in
// the edited scope. The other scope and the unmanaged sections must still match.
func (t pveTrial) resolve(current pveFiles, readAPI func(pveScope, pveFiles) (pveAPIState, error)) (pveTrial, bool, error) {
	step := t.InFlight
	if reflect.DeepEqual(current, t.Expected) {
		t.InFlight = nil
		return t, false, nil
	}
	if step == nil || step.Edit.Scope != pveCluster && step.Edit.Scope != pveNode {
		return t, false, errPVEChanged
	}
	scope := step.Edit.Scope
	other := pveCluster + pveNode - scope
	before, after := t.Expected.Files[scope], current.Files[scope]
	content := pveContents(after)
	if current.Node != t.Expected.Node || !reflect.DeepEqual(current.Files[other], t.Expected.Files[other]) ||
		before.Present && after.Present && before.Mode != after.Mode ||
		content.HasExtraText || content.Options != len(step.Options) || content.Rules != len(step.Rules) ||
		after.Present != (content.Options+content.Rules+len(content.Other) > 0) ||
		!slices.Equal(content.Other, pveContents(before).Other) {
		return t, false, errPVEChanged
	}
	got, err := readAPI(scope, current)
	if err != nil {
		return t, false, err
	}
	if !reflect.DeepEqual(got.Options, step.Options) || !reflect.DeepEqual(got.Rules, step.Rules) {
		return t, false, errPVEChanged
	}
	if step.Rollback {
		if n := len(t.Undo); n == 0 || t.Undo[n-1] != step.Edit {
			return t, false, errors.New("the in-flight Proxmox rollback does not match the undo record")
		}
		t.Undo = t.Undo[:len(t.Undo)-1]
	} else {
		t.Undo = append(slices.Clone(t.Undo), step.Inverse)
	}
	t.Expected, t.InFlight = current, nil
	return t, true, nil
}

func (p *pending) reconcilePVE() (bool, error) {
	if p.PVE.InFlight == nil {
		return false, checkPVEState(p.PVE.Expected)
	}
	current, err := readPVEFiles()
	if err != nil {
		return false, err
	}
	next, applied, err := p.PVE.resolve(current, readPVEAPI)
	if err != nil {
		return false, err
	}
	return applied, p.savePVETrial(next)
}

// Persist the intent and inverse before issuing the mutation. The same
// reconciliation handles command errors, process interruption and reboot.
func (p *pending) executePVE(edit pveEdit, rollback bool) error {
	before := p.PVE.Expected
	if p.PVE.InFlight != nil {
		return errors.New("a Proxmox firewall operation still needs recovery")
	}
	if edit.Scope != pveCluster && edit.Scope != pveNode {
		return errors.New("invalid Proxmox scope")
	}
	if err := checkPVEState(before); err != nil {
		return err
	}
	state, err := readPVEAPI(edit.Scope, before)
	if err != nil {
		return err
	}
	proposed := state
	proposed.Options, proposed.Rules = maps.Clone(state.Options), slices.Clone(state.Rules)
	args, undo, err := edit.project(&proposed, before.Node)
	if err != nil {
		return err
	}
	next := *p.PVE
	if args == nil {
		if rollback {
			next.Undo = next.Undo[:len(next.Undo)-1]
			return p.savePVETrial(next)
		}
		return nil
	}
	next.InFlight = &pveInFlight{Edit: edit, Inverse: undo, Rollback: rollback, Options: proposed.Options, Rules: proposed.Rules}
	if err := p.savePVETrial(next); err != nil {
		return err
	}
	// Recheck after the disk write. Proxmox currently ignores create's digest.
	if err := checkPVEState(before); err != nil {
		next.InFlight = nil
		return errors.Join(err, p.savePVETrial(next))
	}

	_, writeErr := run(nil, "pvesh", args...)
	applied, err := p.reconcilePVE()
	if err != nil {
		return errors.Join(writeErr, err)
	}
	if !applied && writeErr == nil {
		return errors.New("pvesh returned without applying the expected change")
	}
	if applied && rollback {
		return nil
	}
	return writeErr
}

func (p *plan) setPVE(edits []pveEdit, before pveFiles) {
	p.PVEHost = true
	if len(edits) > 0 {
		p.PVE = &pvePlan{Before: before, Edits: edits}
		for _, edit := range edits {
			p.Changes = append(p.Changes, edit.label(before.Node))
		}
		p.Changes = append(p.Changes, "A concurrent GUI edit can stop rollback. See History for the two states.")
	}
}

func (p *pending) applyPVE(edits []pveEdit) error {
	for _, edit := range edits {
		switch {
		case edit.Option != "":
			if err := p.executePVE(edit, false); err != nil {
				return err
			}
		case edit.Remove:
			edit.RuleStep = pveDisablePort
			if err := p.executePVE(edit, false); err != nil {
				return err
			}
		default:
			for _, step := range []pveRuleStep{pveCreatePort, pveMovePort, pveEnablePort} {
				edit.RuleStep, edit.Position = step, pveLastPosition
				if err := p.executePVE(edit, false); err != nil {
					return err
				}
			}
		}
	}
	return writePVEHistory(p.ID, "after", p.PVE.Expected)
}

func (p *pending) rollbackPVE() (string, error) {
	trial := p.PVE
	stop := func() (string, error) {
		current, err := readPVEFiles()
		if err != nil {
			return "", err
		}
		if err := writePVEHistory(p.ID, "expected", trial.Expected); err != nil {
			return "", err
		}
		if err := writePVEHistory(p.ID, "observed", current); err != nil {
			return "", err
		}
		fmt.Println("Proxmox firewall changed outside nwall. Rollback stopped. See the expected and observed configurations in History.")
		return "rollback stopped", nil
	}
	if _, err := p.reconcilePVE(); err != nil {
		if errors.Is(err, errPVEChanged) {
			return stop()
		}
		return "", err
	}
	for len(trial.Undo) > 0 {
		err := p.executePVE(trial.Undo[len(trial.Undo)-1], true)
		if errors.Is(err, errPVEChanged) {
			return stop()
		}
		if err != nil {
			return "", err
		}
	}
	return "rolled back", writePVEHistory(p.ID, "restored", trial.Expected)
}
