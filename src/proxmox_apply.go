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
		if enabled {
			return nil, undo, errors.New("the trial port rule is still enabled")
		}
		state.Rules = slices.Delete(state.Rules, index, index+1)
		return []string{"delete", path, "--digest", state.RuleDigest}, undo, nil
	}
	return nil, undo, errors.New("invalid Proxmox port operation")
}

// Proxmox can reformat the file when it serializes a change. Check the
// untouched sections as content, and keep the exact returned file for the
// next comparison. Options and rules are checked against the API projection.
func pveOtherSections(file savedFile) []string {
	var rows []string
	var included bool
	for _, line := range strings.Split(string(file.Data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") {
			section, _, _ := strings.Cut(line, "#")
			switch strings.ToLower(strings.TrimSpace(section)) {
			case "[options]", "[rules]":
				included = false
			default:
				included = true
			}
		}
		if included {
			rows = append(rows, line)
		}
	}
	return rows
}

// executePVE checks both files, supplies Proxmox's digest to the operation,
// and only adopts a readback after verifying exactly the intended API delta.
// In particular, create currently ignores --digest. A simultaneous GUI edit
// may win during that request, in which case recovery stops after readback.
func executePVE(before pveFiles, edit pveEdit) (pveFiles, pveEdit, bool, error) {
	var undo pveEdit
	if edit.Scope != pveCluster && edit.Scope != pveNode {
		return before, undo, false, errors.New("invalid Proxmox scope")
	}
	if err := checkPVEState(before); err != nil {
		return before, undo, false, err
	}
	state, err := readPVEAPI(edit.Scope, before)
	if err != nil {
		return before, undo, false, err
	}
	proposed := state
	proposed.Options, proposed.Rules = maps.Clone(state.Options), slices.Clone(state.Rules)
	args, undo, err := edit.project(&proposed, before.Node)
	if err != nil || args == nil {
		return before, undo, false, err
	}
	_, writeErr := run(nil, "pvesh", args...)
	after, err := readPVEFiles()
	if err != nil {
		return before, undo, false, errors.Join(writeErr, err)
	}
	if writeErr != nil && reflect.DeepEqual(before, after) {
		return before, undo, false, writeErr
	}
	other := pveCluster + pveNode - edit.Scope
	if after.Node != before.Node || !reflect.DeepEqual(after.Files[other], before.Files[other]) ||
		!slices.Equal(pveOtherSections(after.Files[edit.Scope]), pveOtherSections(before.Files[edit.Scope])) {
		return before, undo, false, errPVEChanged
	}
	got, err := readPVEAPI(edit.Scope, after)
	if err != nil {
		return before, undo, false, errors.Join(writeErr, err)
	}
	if !reflect.DeepEqual(got.Options, proposed.Options) || !reflect.DeepEqual(got.Rules, proposed.Rules) {
		return before, undo, false, errPVEChanged
	}
	return after, undo, true, writeErr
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
	apply := func(edit pveEdit) error {
		after, undo, changed, err := executePVE(p.PVE.Expected, edit)
		if changed {
			p.PVE.Expected = after
			p.PVE.Undo = append(p.PVE.Undo, undo)
			err = errors.Join(err, p.save())
		}
		return err
	}
	for _, edit := range edits {
		switch {
		case edit.Option != "":
			if err := apply(edit); err != nil {
				return err
			}
		case edit.Remove:
			edit.RuleStep = pveDisablePort
			if err := apply(edit); err != nil {
				return err
			}
		default:
			for _, step := range []pveRuleStep{pveCreatePort, pveMovePort, pveEnablePort} {
				edit.RuleStep, edit.Position = step, pveLastPosition
				if err := apply(edit); err != nil {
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
	if err := checkPVEState(trial.Expected); err != nil {
		if errors.Is(err, errPVEChanged) {
			return stop()
		}
		return "", err
	}
	for len(trial.Undo) > 0 {
		last := len(trial.Undo) - 1
		after, _, changed, err := executePVE(trial.Expected, trial.Undo[last])
		if errors.Is(err, errPVEChanged) {
			return stop()
		}
		if err != nil && !changed {
			return "", err
		}
		trial.Expected = after
		trial.Undo = trial.Undo[:last]
		if err := p.save(); err != nil {
			return "", err
		}
	}
	return "rolled back", writePVEHistory(p.ID, "restored", trial.Expected)
}
