package cdp

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

var browserNames = []string{"google chrome", "google-chrome", "google-chrome-stable", "chrome", "chromium", "chromium-browser", "headless_shell",
	"microsoft edge", "msedge", "microsoft-edge", "brave browser", "brave", "brave-browser", "vivaldi", "opera", "chrome-headless-shell"}

// BrowserName: is the executable name that of a known Chromium browser?
func BrowserName(exe string) bool {
	b := strings.ToLower(filepath.Base(exe))
	for _, n := range browserNames {
		if b == n {
			return true
		}
	}
	return false
}

// VerifyListener authenticates the process listening on host:port: its executable must be a known browser.
// Fails closed (lsof missing, process not found, several listeners: refusal). This check rules out a fake CDP
// server launched by a script; it does not protect against an agent that drives a real browser (see docs/LIMITS.md).
func VerifyListener(host, port string) error {
	lsof, err := exec.LookPath("lsof")
	if err != nil {
		return errors.New("lsof not found: cannot identify the CDP port's process (fix the endpoint in the rule: --fill-cdp)")
	}
	out, err := exec.Command(lsof, "-nP", "-iTCP@"+host+":"+port, "-sTCP:LISTEN", "-Fp").Output()
	if err != nil && len(out) == 0 {
		return errors.New("no process is listening on this port")
	}
	var pids []string
	for _, l := range strings.Split(string(out), "\n") {
		if strings.HasPrefix(l, "p") && len(l) > 1 {
			pids = append(pids, l[1:])
		}
	}
	if len(pids) != 1 {
		return fmt.Errorf("%d processes listening (only one expected)", len(pids))
	}
	var exe string
	if runtime.GOOS == "linux" {
		exe, _ = os.Readlink("/proc/" + pids[0] + "/exe")
	} else if b, err := exec.Command("ps", "-o", "comm=", "-p", pids[0]).Output(); err == nil {
		exe = strings.TrimSpace(string(b))
	}
	if exe == "" || !BrowserName(exe) {
		return fmt.Errorf("the listening process is not a known browser (%s)", filepath.Base(exe))
	}
	return nil
}
