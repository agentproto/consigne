package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/agentproto/consigne/internal/admin"
)

func readBrowserPassword() ([]byte, error) {
	const prompt = "Secret value (input masked, Ctrl+C to cancel): "
	fd := int(os.Stdin.Fd())
	var original syscall.Termios
	if err := browserTerminalMode(fd, browserTerminalGet, &original); err != nil {
		return nil, errors.New("open a local terminal to enter this secret")
	}
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGTSTP)
	defer signal.Stop(stop)

	masked := original
	masked.Lflag &^= syscall.ECHO | syscall.ICANON | syscall.ISIG
	masked.Cc[syscall.VMIN] = 0
	masked.Cc[syscall.VTIME] = 1
	if err := browserTerminalMode(fd, browserTerminalFlush, &masked); err != nil {
		return nil, errors.New("cannot mask the input")
	}
	defer func() {
		// Restore and discard unread input in the same terminal operation.
		if err := browserTerminalMode(fd, browserTerminalFlush, &original); err != nil {
			fmt.Fprintln(os.Stderr, "cannot restore the terminal; run stty sane")
		}
		fmt.Fprintln(os.Stderr)
	}()
	fmt.Fprint(os.Stderr, prompt)

	value := make([]byte, 0, (16<<10)+1)
	var character [1]byte
	defer clear(character[:])
	for len(value) < cap(value) {
		select {
		case <-stop:
			clear(value[:cap(value)])
			return nil, errors.New("input cancelled")
		default:
		}
		start := time.Now()
		n, err := syscall.Read(fd, character[:])
		switch {
		case err == syscall.EINTR:
			continue
		case err != nil || n == 0 && time.Since(start) < 50*time.Millisecond:
			clear(value[:cap(value)])
			return nil, errors.New("input interrupted")
		case n == 0:
			// A terminal timeout lets us check the signal channel again.
			continue
		}
		switch b := character[0]; b {
		case 3, 4, 26:
			clear(value[:cap(value)])
			return nil, errors.New("input cancelled")
		case '\r', '\n':
			if len(value) == 0 {
				return nil, errors.New("input cancelled")
			}
			return value, nil
		case 8, 127:
			if len(value) > 0 {
				_, size := utf8.DecodeLastRune(value)
				clear(value[len(value)-size:])
				value = value[:len(value)-size]
			}
		default:
			value = append(value, b)
		}
	}
	clear(value)
	return nil, errors.New("input too long")
}

func browserCredential(cmd string, p *parsed, dir string) error {
	if len(p.pos) != 1 {
		return fmt.Errorf("%s --browser NOM (consigne help)", cmd)
	}
	name := p.pos[0]
	path := "/v1/browser-secrets/" + url.PathEscape(name)
	for key := range p.s {
		if key == "state" || key == "access" ||
			cmd == "add" && (key == "account" || key == "site" || key == "principal" || key == "instance" || key == "submit") {
			continue
		}
		return fmt.Errorf("--%s is incompatible with %s --browser", key, cmd)
	}
	for key := range p.m {
		return fmt.Errorf("--%s is incompatible with --browser", key)
	}
	for key := range p.b {
		if key != "system" && key != "browser" && key != "json" {
			return fmt.Errorf("--%s is incompatible with --browser", key)
		}
	}
	var method string
	var headers map[string]string
	switch cmd {
	case "add":
		method = http.MethodPost
		metadata := admin.BrowserCredential{
			Name: name, Account: p.s["account"], Origin: p.s["site"],
			Principal: p.s["principal"], Instance: p.s["instance"], Access: p.s["access"], Submit: p.s["submit"],
		}
		if err := metadata.Validate(); err != nil {
			return err
		}
		headers = map[string]string{
			"X-Browser-Account": metadata.Account, "X-Browser-Origin": metadata.Origin,
			"X-Browser-Principal": metadata.Principal, "X-Browser-Instance": metadata.Instance,
			"X-Browser-Access": metadata.Access, "X-Browser-Submit": metadata.Submit,
		}
		if c, b := call(dir, http.MethodGet, path, nil, nil); c != http.StatusNotFound {
			if c == http.StatusOK {
				return errors.New("this reference already exists; use rotate --browser to replace it")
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
	var m admin.BrowserCredential
	parsed := json.Unmarshal(b, &m)
	if cmd == "add" && p.s["submit"] == "script" && m.Submit != "script" {
		// An older service ignores the option and stores a post-only record.
		return errors.New("the service did not record --submit script; update it, then rm and add the reference again")
	}
	if p.wantJSON() {
		fmt.Print(string(b))
		return nil
	}
	if parsed != nil {
		return errors.New("vault response unreadable")
	}
	message := map[string]string{"add": "Secret stored", "rotate": "Secret replaced", "rm": "Secret revoked", "list": "Secret stored", "update": "Access updated"}
	fmt.Printf("%s: %s\nAccount: %s\nFill: %s · principal %s · instance %s · access %s · submit %s\n",
		message[cmd], m.Name, m.Account, m.Origin, m.Principal, m.Instance, m.Access, m.SubmitMode())
	return nil
}
