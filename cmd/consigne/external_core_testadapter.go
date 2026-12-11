//go:build testadapter

package main

import (
	"bytes"
	"fmt"
	"github.com/agentproto/consigne/internal/admin"
	"github.com/agentproto/consigne/internal/engine"
	"os"
	"path/filepath"
)

// startExternalCore : si BROKER_STATE_DIR est fixé, le moteur d'essai est aussi piloté par le vrai plan d'administration
// (admin.sock + agent.sock, coffre déverrouillé par BROKER_PASS_FILE), comme en production. Sans la variable : inchangé.
func startExternalCore(e *engine.Engine, port string) {
	dir := os.Getenv("BROKER_STATE_DIR")
	if dir == "" {
		return
	}
	pf, err := os.ReadFile(os.Getenv("BROKER_PASS_FILE"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "BROKER_PASS_FILE illisible:", err)
		os.Exit(1)
	}
	pass := bytes.TrimRight(pf, "\r\n")
	if _, err := os.Stat(filepath.Join(dir, "vault.sbv")); err != nil {
		if err := admin.Init(dir, pass); err != nil {
			fmt.Fprintln(os.Stderr, "init:", err)
			os.Exit(1)
		}
	}
	core := &admin.Core{Dir: dir, E: e, Listen: "127.0.0.1:" + port}
	if err := core.Unlock(pass); err != nil {
		fmt.Fprintln(os.Stderr, "unlock:", err)
		os.Exit(1)
	}
	if _, err := core.ServeSocket(); err != nil {
		fmt.Fprintln(os.Stderr, "admin.sock:", err)
		os.Exit(1)
	}
	if _, err := core.ServeAgentSocket(); err != nil {
		fmt.Fprintln(os.Stderr, "agent.sock:", err)
		os.Exit(1)
	}
}
