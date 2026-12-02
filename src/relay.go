package main

import (
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

const relayProject = "neo-remote-relay"

const (
	relayPublic = "relay"
	relayAdmin  = "admin"
	relayHTTP   = "caddy-http"
	relayHTTPS  = "caddy-https"
)

type relayRule struct {
	Kind    string
	Number  uint16
	Enabled bool
}

func (r relayRule) service() port { return port{"tcp", r.Number} }

func (r relayRule) name() string {
	switch r.Kind {
	case relayPublic:
		return fmt.Sprintf("Neo Remote relay · %d", r.Number)
	case relayAdmin:
		return "Neo Remote relay admin"
	default:
		return "Neo Remote relay Caddy"
	}
}

type relayView struct {
	Known              bool
	ContainerID, Error string
	Public             uint16
	Rules              []relayRule
}

func inspectRelay() relayView {
	client, _ := dockerClient()
	var containers []dockerContainer
	if client != nil {
		containers, _ = dockerContainers(client)
	}
	return detectRelay(client, containers)
}

func (v relayView) warning(f *firewall) string {
	if v.Error != "" && f != nil && f.Deny {
		return v.Error + " Default deny may make the relay unreachable."
	}
	return v.Error
}

func firewallProposal(saved *firewall, admin *sshSession, relay relayView) firewall {
	var draft firewall
	if saved == nil {
		draft = defaults(detectedSSHPort(admin))
	} else {
		draft = *saved
		draft.Ports = slices.Clone(saved.Ports)
		draft.Forwards = slices.Clone(saved.Forwards)
		draft.Relay = slices.Clone(saved.Relay)
		draft.DockerBlocks = slices.Clone(saved.DockerBlocks)
	}
	draft.proposeRelay(relay)
	return draft
}

func relayContainer(c dockerContainer) bool {
	return slices.Contains(c.Names, "/"+relayProject) ||
		c.Labels["com.docker.compose.project"] == relayProject && c.Labels["com.docker.compose.service"] == "relay"
}

func relaySettings(lines []string) map[string]string {
	settings := map[string]string{}
	for _, line := range lines {
		key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		switch strings.TrimSpace(key) {
		case "RELAY_PORT", "ADMIN_HTTPS_PORT", "PROXY_NETWORK", "COMPOSE_PROFILES":
			settings[strings.TrimSpace(key)] = strings.Trim(strings.TrimSpace(value), "\"'")
		}
	}
	return settings
}

func readRelaySettings(dir string) (map[string]string, error) {
	settings := map[string]string{}
	for _, file := range []string{"runtime.env", ".env"} {
		data, err := os.ReadFile(filepath.Join(dir, file))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return nil, err
		}
		for key, value := range relaySettings(strings.Split(string(data), "\n")) {
			settings[key] = value
		}
	}
	return settings, nil
}

func detectRelay(client *http.Client, containers []dockerContainer) relayView {
	dir := "/opt/containers/" + relayProject
	for _, c := range containers {
		if !relayContainer(c) {
			continue
		}
		var inspect struct{ Config struct{ Env []string } }
		err := dockerGet(client, "/containers/"+url.PathEscape(c.ID)+"/json", &inspect)
		settings := relaySettings(inspect.Config.Env)
		if err != nil || settings["RELAY_PORT"] == "" {
			label := c.Labels["com.docker.compose.project.working_dir"]
			if filepath.IsAbs(label) {
				dir = label
			}
			settings, err = readRelaySettings(dir)
		}
		if err != nil {
			return relayView{Error: "Neo Remote relay configuration: " + displayError(err)}
		}
		v := relayFromSettings(settings, c.host(), false)
		v.ContainerID = c.ID
		if c.host() && v.Known {
			for _, proxy := range containers {
				if proxy.host() && proxy.active() && proxy.Labels["com.docker.compose.project"] == relayProject &&
					proxy.Labels["com.docker.compose.service"] == "caddy" {
					v.Rules = append(v.Rules, relayRule{relayHTTP, 80, true}, relayRule{relayHTTPS, 443, true})
					break
				}
			}
		}
		return v
	}
	settings, err := readRelaySettings(dir)
	if err != nil {
		return relayView{Error: "Neo Remote relay configuration: " + displayError(err)}
	}
	if len(settings) == 0 {
		return relayView{}
	}
	return relayFromSettings(settings, settings["PROXY_NETWORK"] == "", slices.Contains(strings.Split(settings["COMPOSE_PROFILES"], ","), "caddy"))
}

func relayFromSettings(settings map[string]string, host, caddy bool) relayView {
	parse := func(key string) uint16 {
		n, err := strconv.ParseUint(settings[key], 10, 16)
		if err != nil {
			return 0
		}
		return uint16(n)
	}
	public, admin := parse("RELAY_PORT"), parse("ADMIN_HTTPS_PORT")
	if public == 0 || settings["ADMIN_HTTPS_PORT"] != "" && admin == 0 {
		return relayView{Error: "Neo Remote relay configuration has a missing or invalid port."}
	}
	v := relayView{Known: true, Public: public}
	if host {
		v.Rules = append(v.Rules, relayRule{relayPublic, public, true})
		if admin != 0 {
			v.Rules = append(v.Rules, relayRule{relayAdmin, admin, true})
		}
		if caddy {
			v.Rules = append(v.Rules, relayRule{relayHTTP, 80, true}, relayRule{relayHTTPS, 443, true})
		}
	}
	return v
}

func (v relayView) publicMapping(c dockerContainer, m dockerMapping) bool {
	return v.Known && c.ID == v.ContainerID && !c.host() && m.Protocol == "tcp" && m.Target == v.Public
}

func (f *firewall) proposeRelay(v relayView) {
	if !v.Known {
		return
	}
	known := slices.Clone(v.Rules)
	for i, rule := range known {
		if previous := slices.IndexFunc(f.Relay, func(r relayRule) bool { return r.Kind == rule.Kind }); previous >= 0 {
			known[i].Enabled = f.Relay[previous].Enabled
		}
		// Treat an existing manual allowance for this service as its named entry.
		if j := slices.Index(f.Ports, rule.service()); j >= 0 {
			f.Ports = without(f.Ports, j)
			known[i].Enabled = true
		}
	}
	f.Relay = known
}

func relayChange(old, next []relayRule) string {
	var changes []string
	for _, rule := range next {
		if slices.Contains(old, rule) {
			continue
		}
		action := "Open "
		if !rule.Enabled {
			action = "Close "
		}
		line := action + rule.name() + " (" + rule.service().String() + ")"
		if !rule.Enabled && rule.Kind == relayPublic {
			line += ". Agents and viewers will be unable to reach the relay"
		}
		changes = append(changes, line)
	}
	for _, rule := range old {
		if !slices.ContainsFunc(next, func(current relayRule) bool { return current.Kind == rule.Kind && current.Number == rule.Number }) {
			changes = append(changes, "Remove "+rule.name()+" ("+rule.service().String()+") from Firewall")
		}
	}
	return strings.Join(changes, " · ")
}
