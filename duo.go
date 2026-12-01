package main

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	duoDir        = statePath + "/duo"
	duoKeyURL     = "https://duo.com/DUO-GPG-PUBLIC-KEY.asc"
	duoKeyPath    = "/etc/apt/keyrings/nwall-duo.asc"
	duoSourcePath = "/etc/apt/sources.list.d/nwall-duo.list"
	duoSigner     = "D8EC4E2058401AE5578C4B3F4B44CE3DFF696172"
	duoModule     = "/lib64/security/pam_duo.so"
)

type duoCredentials struct {
	Integration, Secret, Host string
}

var (
	duoIntegration = regexp.MustCompile(`^[A-Z0-9]{20}$`)
	duoSecret      = regexp.MustCompile(`^[a-zA-Z0-9]{40}$`)
	duoHost        = regexp.MustCompile(`^api-[a-z0-9]+\.duosecurity\.com$`)
)

func (c duoCredentials) config() ([]byte, error) {
	switch {
	case !duoIntegration.MatchString(c.Integration):
		return nil, errors.New("enter the 20-character Duo integration key")
	case !duoSecret.MatchString(c.Secret):
		return nil, errors.New("enter the 40-character Duo secret key")
	case !duoHost.MatchString(c.Host):
		return nil, errors.New("enter the Duo API hostname, such as api-12345678.duosecurity.com")
	}
	return fmt.Appendf(nil, "[duo]\nfailmode = secure\nautopush = yes\nprompts = 1\nikey = %s\nskey = %s\nhost = %s\n",
		c.Integration, c.Secret, c.Host), nil
}

func newDuoID() string {
	var id [16]byte
	rand.Read(id[:])
	return hex.EncodeToString(id[:])
}

func validDuoID(id string) bool {
	b, err := hex.DecodeString(id)
	return err == nil && len(b) == 16 && id == strings.ToLower(id)
}

func duoConfigPath(id string) string { return duoDir + "/" + id + ".conf" }

func installedDuo() bool {
	out, err := run(nil, "dpkg-query", "-W", "-f=${db:Status-Status}", "duo-unix")
	return err == nil && string(out) == "installed"
}

func installDuo() error {
	if installedDuo() {
		return nil
	}
	codename := ""
	release, err := os.ReadFile("/etc/os-release")
	if err != nil {
		return err
	}
	for _, line := range strings.Split(string(release), "\n") {
		if v, ok := strings.CutPrefix(line, "VERSION_CODENAME="); ok {
			codename = strings.Trim(v, "\"'")
		}
	}
	if codename != "trixie" && codename != "bookworm" {
		return errors.New("Duo package installation supports Debian trixie and bookworm")
	}
	if _, err := exec.LookPath("gpg"); err != nil {
		if _, err := runTimeout(3*time.Minute, nil, "apt-get", "update"); err != nil {
			return err
		}
		if _, err := runTimeout(3*time.Minute, nil, "env", "DEBIAN_FRONTEND=noninteractive",
			"apt-get", "-y", "--no-install-recommends", "install", "gpg"); err != nil {
			return err
		}
	}
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Get(duoKeyURL)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("Duo signing key download returned HTTP %d", resp.StatusCode)
	}
	key, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return err
	}
	keyring, err := os.MkdirTemp("", "nwall-duo-key-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(keyring)
	info, err := run(key, "gpg", "--homedir", keyring, "--no-options", "--batch", "--with-colons", "--show-keys")
	if err != nil {
		return fmt.Errorf("verify Duo signing key: %w", err)
	}
	pubKeys, fingerprint := 0, ""
	for _, line := range strings.Split(string(info), "\n") {
		fields := strings.Split(line, ":")
		if fields[0] == "pub" {
			pubKeys++
		}
		if fields[0] == "fpr" && len(fields) > 9 && fingerprint == "" {
			fingerprint = fields[9]
		}
	}
	if pubKeys != 1 || fingerprint != duoSigner {
		return errors.New("the download does not contain the expected Duo package signing key")
	}
	source := fmt.Appendf(nil, "deb [signed-by=%s] https://pkg.duosecurity.com/Debian %s main\n", duoKeyPath, codename)
	for _, f := range []struct {
		path string
		data []byte
	}{{duoKeyPath, key}, {duoSourcePath, source}} {
		old, err := readFile(f.path)
		if err != nil {
			return err
		}
		if old.Present && !bytes.Equal(old.Data, f.data) {
			return fmt.Errorf("another Duo package configuration exists at %s", f.path)
		}
		if !old.Present {
			if err := os.MkdirAll(filepath.Dir(f.path), 0755); err != nil {
				return err
			}
			if err := atomicFile(f.path, f.data, 0644); err != nil {
				return err
			}
		}
	}
	if _, err := runTimeout(3*time.Minute, nil, "apt-get", "update",
		"-o", "Dir::Etc::sourcelist="+duoSourcePath, "-o", "Dir::Etc::sourceparts=-",
		"-o", "APT::Get::List-Cleanup=0"); err != nil {
		return err
	}
	_, err = runTimeout(3*time.Minute, nil, "env", "DEBIAN_FRONTEND=noninteractive", "apt-get",
		"-y", "--no-install-recommends", "install", "duo-unix")
	return err
}

func prepareDuo(change *sshChange) error {
	settings, err := parseSSHSettings(change.After.Files[sshdDropinPath])
	if err != nil || settings.Duo == "" {
		return err
	}
	if info, err := os.Stat(duoModule); err != nil || !info.Mode().IsRegular() {
		return errors.New("the Duo Unix package did not install its PAM module at " + duoModule)
	}
	if err := privateDir(duoDir); err != nil {
		return err
	}
	if change.NewCredential != "" {
		return atomicFile(duoConfigPath(change.NewCredential), change.credential, 0600)
	}
	file, err := readFile(duoConfigPath(settings.Duo))
	if err != nil {
		return err
	}
	if !file.Present || file.Mode != 0600 {
		return errors.New("the root-only Duo credentials for this SSH version are missing")
	}
	return nil
}

// OpenSSH runs PAM authentication in a privileged worker. pam_exec is called
// in that same PAM stack, so the kernel-authenticated journal PID identifies
// this attempt even if other SSH clients use the same account and address.
func verifyDuoAuthentication() error {
	parent := os.Getppid()
	exe, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", parent))
	service := os.Getenv("PAM_SERVICE")
	if err != nil || !sshExecutable(exe) || (service != "sshd" && service != sshdRootPAM) || os.Getenv("PAM_TYPE") != "auth" {
		return errors.New("Duo verification requires the trusted sshd PAM worker")
	}
	account, peer := os.Getenv("PAM_USER"), os.Getenv("PAM_RHOST")
	if account == "" || peer == "" {
		return errors.New("Duo verification needs the authenticated user and SSH peer")
	}
	process, err := readProcess(parent)
	if err != nil {
		return err
	}
	hz, err := kernelClockFrequency()
	if err != nil {
		return err
	}
	clock, err := bootClock()
	if err != nil {
		return err
	}
	age := time.Duration(clock) - time.Duration(float64(process.Started)/hz*float64(time.Second))
	notBefore := time.Now().Add(-max(age, 0) - 20*time.Millisecond).UnixMicro()
	want := fmt.Sprintf("Successful Duo login for '%s' from %s", account, peer)
	args := []string{"--quiet", "--no-pager", "--boot", "--output=json", "--since=-2min",
		"_UID=0", "_PID=" + strconv.Itoa(parent), "MESSAGE=" + want}
	for range 8 {
		out, err := run(nil, "/usr/bin/journalctl", args...)
		if err != nil {
			return errors.New("could not read the Duo authentication journal")
		}
		for _, line := range bytes.Split(out, []byte("\n")) {
			var record struct {
				Message string `json:"MESSAGE"`
				Time    int64  `json:"__REALTIME_TIMESTAMP,string"`
			}
			if json.Unmarshal(line, &record) == nil && record.Time >= notBefore && record.Message == want {
				return recordDuoTransport()
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	return errors.New("Duo did not report a successful second factor")
}

func duoProofDir(p *pending) (string, error) {
	if _, err := time.Parse(versionTime, p.ID); err != nil {
		return "", err
	}
	return runPath + "/duo-" + p.ID, nil
}

func (p *pending) duoProofPath(ssh *sshSession) (string, error) {
	dir, err := duoProofDir(p)
	if err != nil {
		return "", err
	}
	if _, err := strconv.ParseUint(ssh.Inode, 10, 64); err != nil {
		return "", err
	}
	return dir + "/" + ssh.Inode, nil
}

func recordDuoTransport() error {
	p, err := currentPending()
	if err != nil || p == nil || p.Committed || p.SSH == nil || !p.SSH.DuoEnabled {
		return err
	}
	ssh, err := activeSSH()
	if err != nil || ssh == nil {
		return errors.New("could not identify the SSH transport during Duo authentication")
	}
	path, err := p.duoProofPath(ssh)
	if err != nil {
		return err
	}
	if err := privateDir(filepath.Dir(path)); err != nil {
		return err
	}
	return saveJSON(path, ssh)
}

func (p *pending) provenDuo(ssh *sshSession) bool {
	if !p.RequiresSSH || p.SSH == nil || !p.SSH.DuoEnabled {
		return true
	}
	if ssh == nil {
		return false
	}
	path, err := p.duoProofPath(ssh)
	if err != nil {
		return false
	}
	var proof sshSession
	return loadJSON(path, &proof) == nil && proof.Inode == ssh.Inode &&
		proof.Local == ssh.Local && proof.Peer == ssh.Peer && proof.Started == ssh.Started
}
