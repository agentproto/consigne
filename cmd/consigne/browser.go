package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"syscall"
	"unicode/utf8"

	"github.com/agentproto/consigne/internal/admin"
)

func terminalMode(args ...string) ([]byte, error) {
	cmd := exec.Command("/bin/stty", args...)
	cmd.Stdin = os.Stdin
	return cmd.Output()
}

func readBrowserPassword() ([]byte, error) {
	const prompt = "Valeur du secret (saisie masquée, Ctrl+C pour annuler) : "
	if !isTTY(os.Stdin) {
		return nil, errors.New("ouvrez un terminal local pour saisir ce secret")
	}
	state, err := terminalMode("-g")
	if err != nil {
		return nil, errors.New("impossible de lire le mode du terminal")
	}
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGTSTP)
	defer signal.Stop(stop)
	defer func() {
		if _, err := terminalMode(string(bytes.TrimSpace(state))); err != nil {
			fmt.Fprintln(os.Stderr, "restauration du terminal impossible ; exécutez stty sane")
		}
		fmt.Fprintln(os.Stderr)
	}()
	if _, err := terminalMode("-echo", "-icanon", "-isig", "min", "1", "time", "0"); err != nil {
		return nil, errors.New("impossible de masquer la saisie")
	}
	fmt.Fprint(os.Stderr, prompt)
	result := make(chan []byte)
	finished := make(chan struct{})
	defer close(finished)
	go func() {
		value := make([]byte, 0, (16<<10)+1)

		var character [1]byte
		defer clear(character[:])
		for len(value) < cap(value) {
			_, err := os.Stdin.Read(character[:])
			b := character[0]
			switch {
			case err != nil || b == 3 || b == 4 || b == 26:
				value = value[:0]
			case b == '\r' || b == '\n':
				break
			case b == 8 || b == 127:
				if len(value) > 0 {
					_, size := utf8.DecodeLastRune(value)
					clear(value[len(value)-size:])
					value = value[:len(value)-size]
				}
				continue
			default:
				value = append(value, b)
				continue
			}
			break
		}
		select {
		case result <- value:
		case <-finished:
			clear(value[:cap(value)])
		}
	}()
	select {
	case value := <-result:
		if len(value) == 0 {
			clear(value[:cap(value)])
			return nil, errors.New("saisie annulée")
		}
		if len(value) > 16<<10 {
			clear(value)
			return nil, errors.New("saisie trop longue")
		}
		return value, nil
	case <-stop:
		return nil, errors.New("saisie annulée")
	}
}

func browserCredential(cmd string, p *parsed, dir string) error {
	if len(p.pos) != 1 {
		return fmt.Errorf("%s --browser NOM (consigne help)", cmd)
	}
	name := p.pos[0]
	path := "/v1/browser-secrets/" + url.PathEscape(name)
	for key := range p.s {
		if key == "state" || key == "access" ||
			cmd == "add" && (key == "account" || key == "site" || key == "principal" || key == "instance") {
			continue
		}
		return fmt.Errorf("--%s est incompatible avec %s --browser", key, cmd)
	}
	for key := range p.m {
		return fmt.Errorf("--%s est incompatible avec --browser", key)
	}
	for key := range p.b {
		if key != "system" && key != "browser" && key != "json" {
			return fmt.Errorf("--%s est incompatible avec --browser", key)
		}
	}
	var method string
	var headers map[string]string
	switch cmd {
	case "add":
		method = http.MethodPost
		metadata := admin.BrowserCredential{
			Name: name, Account: p.s["account"], Origin: p.s["site"],
			Principal: p.s["principal"], Instance: p.s["instance"], Access: p.s["access"],
		}
		if err := metadata.Validate(); err != nil {
			return err
		}
		headers = map[string]string{
			"X-Browser-Account": metadata.Account, "X-Browser-Origin": metadata.Origin,
			"X-Browser-Principal": metadata.Principal, "X-Browser-Instance": metadata.Instance,
			"X-Browser-Access": metadata.Access,
		}
		if c, b := call(dir, http.MethodGet, path, nil, nil); c != http.StatusNotFound {
			if c == http.StatusOK {
				return errors.New("cette référence existe déjà ; utilisez rotate --browser pour la remplacer")
			}
			apiErr(c, b)
		}
	case "update":
		method = http.MethodPatch
		headers = map[string]string{"X-Browser-Access": p.s["access"]}
	case "list":
		method = http.MethodGet
	case "rotate":
		method = http.MethodPut
		if c, b := call(dir, http.MethodGet, path, nil, nil); c != http.StatusOK {
			apiErr(c, b)
		}
	case "rm":
		method = http.MethodDelete
	}
	var value []byte
	if method == http.MethodPost || method == http.MethodPut {
		var err error
		value, err = readBrowserPassword()
		if err != nil {
			return err
		}
	}
	// The Unix HTTP client may exit on a failed connection. Its diagnostic
	// uses only the socket path and never includes the request body.
	c, b := call(dir, method, path, headers, value)
	clear(value)
	if c != http.StatusOK {
		apiErr(c, b)
	}
	if p.wantJSON() {
		fmt.Print(string(b))
		return nil
	}
	var m admin.BrowserCredential
	if err := json.Unmarshal(b, &m); err != nil {
		return errors.New("réponse du coffre illisible")
	}
	message := map[string]string{"add": "Secret enregistré", "rotate": "Secret remplacé", "rm": "Secret révoqué", "list": "Secret enregistré", "update": "Accès mis à jour"}
	fmt.Printf("%s : %s\nCompte : %s\nRemplissage : %s · principal %s · instance %s · accès %s\n",
		message[cmd], m.Name, m.Account, m.Origin, m.Principal, m.Instance, m.Access)
	return nil
}
