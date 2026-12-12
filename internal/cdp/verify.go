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

// BrowserName : le nom d'exécutable est-il celui d'un navigateur Chromium connu ?
func BrowserName(exe string) bool {
	b := strings.ToLower(filepath.Base(exe))
	for _, n := range browserNames {
		if b == n {
			return true
		}
	}
	return false
}

// VerifyListener authentifie le processus qui écoute sur host:port : son exécutable doit être un navigateur connu.
// Échoue fermé (lsof absent, processus introuvable, plusieurs écouteurs : refus). Ce contrôle écarte un faux serveur
// CDP lancé par un script ; il ne protège pas d'un agent qui pilote un vrai navigateur (voir docs/LIMITES.md).
func VerifyListener(host, port string) error {
	lsof, err := exec.LookPath("lsof")
	if err != nil {
		return errors.New("lsof introuvable : impossible d'identifier le processus du port CDP (fixer le point dans la règle : --fill-cdp)")
	}
	out, err := exec.Command(lsof, "-nP", "-iTCP@"+host+":"+port, "-sTCP:LISTEN", "-Fp").Output()
	if err != nil && len(out) == 0 {
		return errors.New("aucun processus n'écoute sur ce port")
	}
	var pids []string
	for _, l := range strings.Split(string(out), "\n") {
		if strings.HasPrefix(l, "p") && len(l) > 1 {
			pids = append(pids, l[1:])
		}
	}
	if len(pids) != 1 {
		return fmt.Errorf("%d processus à l'écoute (un seul attendu)", len(pids))
	}
	var exe string
	if runtime.GOOS == "linux" {
		exe, _ = os.Readlink("/proc/" + pids[0] + "/exe")
	} else if b, err := exec.Command("ps", "-o", "comm=", "-p", pids[0]).Output(); err == nil {
		exe = strings.TrimSpace(string(b))
	}
	if exe == "" || !BrowserName(exe) {
		return fmt.Errorf("le processus à l'écoute n'est pas un navigateur connu (%s)", filepath.Base(exe))
	}
	return nil
}
