package main

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/agentproto/consigne/internal/mcp"
)

func laneListen(t *testing.T, p string) {
	t.Helper()
	l, err := net.Listen("unix", p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
}

// Lane() fails closed: only a trusted socket directly in the state directory is the agent lane.
func TestAgentBackendLane(t *testing.T) {
	t.Setenv("CONSIGNE_AGENT_SOCK", "")
	t.Setenv("CONSIGNE_TRUST_SOCK", "")
	mk := func() (base, state string) {
		base, _ = os.MkdirTemp("", "cl")
		t.Cleanup(func() { os.RemoveAll(base) })
		state = filepath.Join(base, "state")
		os.Mkdir(state, 0o700)
		return
	}

	// no socket at all: "agent" (tools say "broker unreachable"), and Do reports errNoSock, never exits
	_, state := mk()
	b := newAgentBackend(state)
	if l := b.Lane(); l != mcp.LaneAgent {
		t.Fatalf("no socket: %s", l)
	}
	if _, _, err := b.Do("GET", "/v1/status", nil); !errors.Is(err, errNoSock) {
		t.Fatalf("no socket Do: %v", err)
	}

	// private socket next to the state: agent
	laneListen(t, filepath.Join(state, "agent.sock"))
	if l := newAgentBackend(state).Lane(); l != mcp.LaneAgent {
		t.Fatalf("private: %s", l)
	}

	// only the public socket (neighbouring .pub directory): public
	_, state = mk()
	pub := state + ".pub"
	os.Mkdir(pub, 0o700)
	laneListen(t, filepath.Join(pub, "agent.sock"))
	if l := newAgentBackend(state).Lane(); l != mcp.LanePublic {
		t.Fatalf("public: %s", l)
	}

	// private socket present but untrusted (group/other-writable parent): never the agent lane; falls back to public
	_, state = mk()
	laneListen(t, filepath.Join(state, "agent.sock"))
	os.Chmod(state, 0o777)
	pub = state + ".pub"
	os.Mkdir(pub, 0o700)
	laneListen(t, filepath.Join(pub, "agent.sock"))
	if l := newAgentBackend(state).Lane(); l != mcp.LanePublic {
		t.Fatalf("untrusted private + public: %s", l)
	}

	// untrusted socket and nothing else: resolve error other than errNoSock -> public, Do says "untrusted", no exit
	_, state = mk()
	laneListen(t, filepath.Join(state, "agent.sock"))
	os.Chmod(state, 0o777)
	b = newAgentBackend(state)
	if l := b.Lane(); l != mcp.LanePublic {
		t.Fatalf("untrusted only: %s", l)
	}
	if _, _, err := b.Do("GET", "/v1/status", nil); !errors.Is(err, mcp.ErrSocketUntrusted) {
		t.Fatalf("untrusted Do: %v", err)
	}

	// CONSIGNE_AGENT_SOCK pointing outside the state directory can only demote to public
	base, state := mk()
	laneListen(t, filepath.Join(state, "agent.sock"))
	out := filepath.Join(base, "forced")
	os.Mkdir(out, 0o700)
	laneListen(t, filepath.Join(out, "a.sock"))
	t.Setenv("CONSIGNE_AGENT_SOCK", filepath.Join(out, "a.sock"))
	if l := newAgentBackend(state).Lane(); l != mcp.LanePublic {
		t.Fatalf("env override outside state: %s", l)
	}
	// rejected override (untrusted directory): no promotion either
	os.Chmod(out, 0o777)
	if l := newAgentBackend(state).Lane(); l != mcp.LanePublic {
		t.Fatalf("rejected env override: %s", l)
	}

	// resolved once: the lane and the socket reused by Do are the same, even if the environment changes afterwards
	t.Setenv("CONSIGNE_AGENT_SOCK", "")
	_, state = mk()
	laneListen(t, filepath.Join(state, "agent.sock"))
	b = newAgentBackend(state)
	s1, _, _ := b.resolve()
	t.Setenv("CONSIGNE_AGENT_SOCK", filepath.Join(out, "a.sock"))
	if s2, _, _ := b.resolve(); s1 != s2 {
		t.Fatalf("resolved twice: %s %s", s1, s2)
	}
}
