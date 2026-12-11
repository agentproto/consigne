//go:build testadapter

package main

import (
	"github.com/agentproto/consigne/internal/engine"
	"github.com/agentproto/consigne/internal/proxy"
	"net"
	"net/http"
)

func newTestHandler(e *engine.Engine, lb *safeBuf) *proxy.Handler {
	return &proxy.Handler{E: e, Test: testHook(e, lb)}
}
func newServer(h *proxy.Handler) *http.Server { return proxy.NewServer(h) }
func wrapPeek(l net.Listener) net.Listener    { return proxy.PeekListener(l) }
