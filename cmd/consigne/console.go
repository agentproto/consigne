package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

func consoleCmd(args []string) {
	if len(args) == 0 {
		die(errors.New("console: subcommand required (list|log|status|spaces|browsers)"))
	}
	sub := args[0]
	rest := args[1:]
	p := parse("console "+sub, rest, spec{strs: []string{"console-sock", "secret", "space", "before", "n"}, bools: []string{"json"}})
	sock := p.s["console-sock"]
	if sock == "" {
		sock = os.Getenv("CONSIGNE_CONSOLE_SOCK")
	}
	if sock == "" {
		die(errors.New("console socket required (--console-sock or CONSIGNE_CONSOLE_SOCK)"))
	}
	switch sub {
	case "list", "status", "log", "spaces", "browsers":
	default:
		die(fmt.Errorf("console: unknown subcommand %q (list|log|status|spaces|browsers)", sub))
	}
	path := ""
	switch sub {
	case "list":
		path = "/v1/console/secrets"
		if v := p.s["space"]; v != "" {
			path += "?space=" + urlQueryEscape(v)
		}
	case "spaces":
		path = "/v1/console/spaces"
	case "browsers":
		path = "/v1/console/browser-secrets"
	case "status":
		path = "/v1/console/status"
	case "log":
		q := []string{}
		if v := p.s["secret"]; v != "" {
			q = append(q, "secret="+urlQueryEscape(v))
		}
		if v := p.s["space"]; v != "" {
			q = append(q, "space="+urlQueryEscape(v))
		}
		if v := p.s["before"]; v != "" {
			q = append(q, "before="+urlQueryEscape(v))
		}
		if v := p.s["n"]; v != "" {
			q = append(q, "n="+urlQueryEscape(v))
		}
		path = "/v1/console/log"
		if len(q) > 0 {
			path += "?" + strings.Join(q, "&")
		}
	}
	b, err := consoleCall(sock, path)
	if err != nil {
		die(err)
	}
	if p.wantJSON() || !isTTY(os.Stdout) {
		// normalize JSON output
		var v any
		if json.Unmarshal(b, &v) == nil {
			out, _ := json.Marshal(v)
			fmt.Println(string(out))
			return
		}
		fmt.Println(string(b))
		return
	}
	// human readable minimal
	switch sub {
	case "status":
		var st struct {
			Locked  bool   `json:"locked"`
			Version string `json:"version"`
			Counts  *struct {
				Secrets         int `json:"secrets"`
				Spaces          int `json:"spaces"`
				PendingRequests int `json:"pending_requests"`
				ActiveSessions  int `json:"active_sessions"`
				ActiveGrants    int `json:"active_grants"`
			} `json:"counts"`
		}
		if json.Unmarshal(b, &st) != nil {
			fmt.Println(string(b))
			return
		}
		state := "UNLOCKED"
		if st.Locked {
			state = "LOCKED"
		}
		fmt.Printf("vault: %s\nversion: %s\n", state, st.Version)
		if c := st.Counts; c != nil {
			fmt.Printf("secrets: %d\nspaces: %d\npending requests: %d\nactive sessions: %d\nactive grants: %d\n", c.Secrets, c.Spaces, c.PendingRequests, c.ActiveSessions, c.ActiveGrants)
		}
	case "list":
		var items []map[string]any
		if json.Unmarshal(b, &items) != nil {
			fmt.Println(string(b))
			return
		}
		if len(items) == 0 {
			fmt.Println("no secret")
			return
		}
		for _, it := range items {
			fmt.Printf("- %v", it["name"])
			if n, _ := it["note"].(string); n != "" {
				fmt.Printf("  note=%q", n)
			}
			if lu, _ := it["last_used"].(string); lu != "" {
				fmt.Printf("  last use=%s", lu)
			}
			fmt.Println()
		}
	case "browsers":
		var items []struct {
			Name     string `json:"name"`
			Account  string `json:"account"`
			Origin   string `json:"origin"`
			Access   string `json:"access"`
			Submit   string `json:"submit"`
			LastUsed string `json:"last_used"`
		}
		if json.Unmarshal(b, &items) != nil {
			fmt.Println(string(b))
			return
		}
		if len(items) == 0 {
			fmt.Println("no browser enrollment")
			return
		}
		for _, it := range items {
			fmt.Printf("- %s  account=%s  %s  access=%s  submit=%s", it.Name, it.Account, it.Origin, it.Access, it.Submit)
			if it.LastUsed != "" {
				fmt.Printf("  last use=%s", it.LastUsed)
			}
			fmt.Println()
		}
	case "log":
		var resp struct {
			Chain map[string]any    `json:"chain"`
			Lines []json.RawMessage `json:"lines"`
		}
		if json.Unmarshal(b, &resp) != nil {
			fmt.Println(string(b))
			return
		}
		if ok, _ := resp.Chain["ok"].(bool); ok {
			fmt.Println("chain: intact")
		} else {
			fmt.Printf("chain: altered (after %v lines)\n", resp.Chain["altered_after"])
		}
		for _, l := range resp.Lines {
			fmt.Println(string(l))
		}
	}
}

func urlQueryEscape(s string) string { return url.QueryEscape(s) }

func consoleCall(sock, path string) ([]byte, error) {
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", sock)
	}}}
	resp, err := client.Get("http://console" + path)
	if err != nil {
		return nil, fmt.Errorf("console socket unreachable (%s): %w", sock, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if resp.StatusCode != 200 {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(b, &e)
		if e.Error == "" {
			e.Error = strings.TrimSpace(string(b))
		}
		return nil, fmt.Errorf("%s (HTTP %d)", e.Error, resp.StatusCode)
	}
	return b, nil
}
