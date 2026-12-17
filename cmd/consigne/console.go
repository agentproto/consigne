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
		die(errors.New("console : sous-commande requise (list|log|status)"))
	}
	sub := args[0]
	rest := args[1:]
	p := parse("console "+sub, rest, spec{strs: []string{"console-sock", "secret", "before", "n"}, bools: []string{"json"}})
	sock := p.s["console-sock"]
	if sock == "" {
		sock = os.Getenv("CONSIGNE_CONSOLE_SOCK")
	}
	if sock == "" {
		die(errors.New("socket console requis (--console-sock ou CONSIGNE_CONSOLE_SOCK)"))
	}
	switch sub {
	case "list", "status", "log":
	default:
		die(fmt.Errorf("console : sous-commande inconnue %q (list|log|status)", sub))
	}
	path := ""
	switch sub {
	case "list":
		path = "/v1/console/secrets"
	case "status":
		path = "/v1/console/status"
	case "log":
		q := []string{}
		if v := p.s["secret"]; v != "" {
			q = append(q, "secret="+urlQueryEscape(v))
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
			Locked   bool     `json:"locked"`
			Version  string   `json:"version"`
			Passkeys []string `json:"passkeys"`
		}
		if json.Unmarshal(b, &st) != nil {
			fmt.Println(string(b))
			return
		}
		state := "DÉVERROUILLÉ"
		if st.Locked {
			state = "VERROUILLÉ"
		}
		fmt.Printf("coffre : %s\nversion : %s\npasskeys : %d\n", state, st.Version, len(st.Passkeys))
	case "list":
		var items []map[string]any
		if json.Unmarshal(b, &items) != nil {
			fmt.Println(string(b))
			return
		}
		if len(items) == 0 {
			fmt.Println("aucun secret")
			return
		}
		for _, it := range items {
			fmt.Printf("- %v", it["name"])
			if n, _ := it["note"].(string); n != "" {
				fmt.Printf("  note=%q", n)
			}
			if lu, _ := it["last_used"].(string); lu != "" {
				fmt.Printf("  dernière utilisation=%s", lu)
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
			fmt.Println("chaîne : intacte")
		} else {
			fmt.Printf("chaîne : altérée (après %v lignes)\n", resp.Chain["altered_after"])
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
		return nil, fmt.Errorf("socket console injoignable (%s) : %w", sock, err)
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
