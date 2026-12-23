package admin

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/agentproto/consigne/internal/audit"
	"github.com/agentproto/consigne/internal/cdp"
	"github.com/agentproto/consigne/internal/execx"
	"github.com/agentproto/consigne/internal/model"
)

// ExecReq: "consigne exec". Argv is the TEMPLATE (with {NAME}); substitution happens here, never on the caller's side.
type ExecReq struct {
	Secrets     []string `json:"secrets"`
	StdinSecret string   `json:"stdin_secret,omitempty"`
	StdinNL     bool     `json:"stdin_newline,omitempty"`
	Argv        []string `json:"argv"`
	Timeout     string   `json:"timeout,omitempty"`
	via         string   // "agent" if the call comes from agent.sock
	peer        string   // socket peer of an agent-lane call
	session     string   // validated session of an agent-lane call ("" = session-less)
}

// ExecResp: FILTERED output (values and usual forms replaced by ***).
type ExecResp struct {
	ExitCode int    `json:"exit_code"`
	Stdout   string `json:"stdout"`
	Stderr   string `json:"stderr"`
	Truncate bool   `json:"truncated,omitempty"`
}

const maxOut = 8 << 20

// capSlack: margin captured beyond maxOut so as to filter BEFORE truncating (a value straddling the limit).
const capSlack = 256 << 10

type capBuf struct {
	b     bytes.Buffer
	trunc bool
}

func (c *capBuf) Write(p []byte) (int, error) {
	if room := maxOut + capSlack - c.b.Len(); len(p) > room {
		c.trunc = true
		if room > 0 {
			c.b.Write(p[:room])
		}
		return len(p), nil
	}
	return c.b.Write(p)
}

func realPath(p string) string {
	if r, err := filepath.EvalSymlinks(p); err == nil {
		return r
	}
	return p
}

func cmdLine(argv []string) string {
	s := strings.Join(argv, " ")
	if len([]rune(s)) > 300 {
		s = string([]rune(s)[:300]) + "…"
	}
	return cleanText(s, 320)
}

func (k *Core) denyExec(req ExecReq, names []string, argv []string, why string) error {
	k.E.Audit.Record(audit.Event{Via: req.via, Peer: req.peer, Session: req.session, Result: "exec-denied", Secret: strings.Join(names, ","), Reason: why + " : " + cmdLine(argv)})
	return errors.New("exec refused: " + why)
}

func contains(l []string, x string) bool {
	for _, v := range l {
		if v == x {
			return true
		}
	}
	return false
}

// execCheck: are the command, its arguments and the binary allowed by the rule? Returns the refusal reason, or "".
func execCheck(rule model.Rule, name, path string, args []string, inArgv bool, valueLen int, agent bool) string {
	if valueLen < execx.MinValueLen {
		return "value shorter than 8 bytes: pattern-based output filtering is not reliable (exec refused for " + name + ")"
	}
	if inArgv && !rule.ExecArgv {
		return "{NAME} substitution in arguments not enabled for " + name + " (visible in ps; --exec-argv, or --stdin-secret)"
	}
	e, ok := execx.Match(rule.ExecAllow, path, args, realPath)
	if !ok {
		return "command or arguments outside the allowlist for " + name
	}
	// Agent path: the command runs under the daemon's UID. No free argument: exactly the rule's prefix,
	// followed at most by the single {NAME} marker (form --exec-allow 'CMD:ARGS {SECRET}').
	if agent && !e.Exact && len(args) != len(e.Prefix) {
		return "agent path: the rule of " + name + " must fix the exact arguments (full prefix, or prefix + {SECRET}); free arguments refused"
	}
	if e.Pin != "" {
		if h, err := execx.FileSHA256(path); err != nil || h != e.Pin {
			return "binary fingerprint differs from the allowlist's for " + name
		}
	} else if err := execx.CheckBinary(path); err != nil {
		return "unsafe binary for " + name + ": " + err.Error() + " (--exec-pin to pin its fingerprint)"
	}
	return ""
}

// Exec runs the command with values substituted in the arguments (or on standard input), under each secret's
// allowlist, and returns the filtered output. Values are never in the child's environment.
func (k *Core) Exec(req ExecReq) (ExecResp, error) {
	var resp ExecResp
	names := append([]string(nil), req.Secrets...)
	if req.StdinSecret != "" {
		names = append(names, req.StdinSecret)
	}
	if req.via == viaAgent && k.AgentExecOff {
		return resp, k.refuseAgentLane("exec", names, req.peer, req.session)
	}
	if req.via == viaAgent {
		if err := k.agentSpaceBlocked("exec", names, req.peer, req.session); err != nil {
			return resp, err
		}
	}
	if len(req.Argv) == 0 || req.Argv[0] == "" {
		return resp, errors.New("exec: command required")
	}
	if len(names) == 0 {
		return resp, errors.New("exec: at least one --secret or --stdin-secret")
	}
	dedup := map[string]bool{}
	for _, n := range names {
		if dedup[n] {
			return resp, errors.New("exec: repeated secret: " + n)
		}
		dedup[n] = true
	}
	if strings.Contains(req.Argv[0], "{") {
		return resp, k.denyExec(req, names, req.Argv, "no {NAME} in the command name")
	}
	timeout := 60 * time.Second
	if req.Timeout != "" {
		d, err := time.ParseDuration(req.Timeout)
		if err != nil || d <= 0 || d > 10*time.Minute {
			return resp, errors.New("exec: --timeout between 1s and 10m")
		}
		timeout = d
	}
	if req.via == viaAgent {
		if timeout > agentMaxExec {
			timeout = agentMaxExec
		}
		if !k.acquireAgentSlot() {
			return resp, k.denyExec(req, names, req.Argv, "too many simultaneous exec/fill on the agent path")
		}
		defer k.releaseAgentSlot()
	}
	// Path resolved by the daemon (the caller's PATH does not count); only absolute paths or ones in the daemon's PATH.
	path := req.Argv[0]
	if !filepath.IsAbs(path) {
		if strings.Contains(path, "/") {
			return resp, k.denyExec(req, names, req.Argv, "relative path refused")
		}
		p, err := exec.LookPath(path)
		if err != nil {
			return resp, k.denyExec(req, names, req.Argv, "command not found")
		}
		path = p
	}
	path, _ = filepath.Abs(path)
	path = realPath(path)

	k.mu.Lock()
	if k.v == nil || !k.v.Unlocked() {
		k.mu.Unlock()
		return resp, errors.New("vault locked")
	}
	values := map[string][]byte{}
	var all [][]byte
	var denyWhy string
	for _, n := range names {
		var meta *model.SecretMeta
		for i := range k.c.Meta.Secrets {
			if k.c.Meta.Secrets[i].Name == n {
				meta = &k.c.Meta.Secrets[i]
			}
		}
		switch {
		case meta == nil:
			denyWhy = "unknown secret: " + n
		case meta.Sign != "":
			denyWhy = "composite secret not supported: " + n
		case len(meta.Rule.ExecAllow) == 0:
			denyWhy = "no exec allowlist for " + n + " (consigne update " + n + " --exec-allow CMD[:ARGS])"
		default:
			denyWhy = execCheck(meta.Rule, n, path, req.Argv[1:], contains(req.Secrets, n), len(k.c.Values[n].Bytes()), req.via == viaAgent)
		}
		if denyWhy != "" {
			break
		}
		v := append([]byte(nil), k.c.Values[n].Bytes()...)
		values[n] = v
		all = append(all, v)
	}
	k.mu.Unlock()
	wipe := func() {
		for _, v := range all {
			for i := range v {
				v[i] = 0
			}
		}
	}
	defer wipe()
	if denyWhy != "" {
		return resp, k.denyExec(req, names, req.Argv, denyWhy)
	}
	for _, n := range req.Secrets {
		if execx.Placeholders(req.Argv, n) == 0 {
			return resp, k.denyExec(req, names, req.Argv, "{"+n+"} missing from the arguments")
		}
	}
	argSecrets := map[string][]byte{}
	for _, n := range req.Secrets {
		argSecrets[n] = values[n]
	}
	args, _ := execx.Substitute(req.Argv, argSecrets)

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args[1:]...)
	// Private working directory: fresh, empty, 0700, owned by the daemon, removed after the exec, and never inside the
	// state directory (vault, passphrase file): a tool that reads the current directory finds neither the state nor
	// anything planted by another user.
	cwd, cerr := k.execWorkDir()
	if cerr != nil {
		return resp, cerr
	}
	defer os.RemoveAll(cwd)
	cmd.Dir = cwd
	// Fixed PATH: an allowed binary that launches a subprogram by name does not pick up a directory chosen by the agent.
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "HOME=" + os.Getenv("HOME"), "LANG=C.UTF-8"}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) } // the whole group, not only the child
	cmd.WaitDelay = 3 * time.Second
	if req.StdinSecret != "" {
		in := append([]byte(nil), values[req.StdinSecret]...)
		if req.StdinNL {
			in = append(in, '\n')
		}
		cmd.Stdin = bytes.NewReader(in)
		defer func() {
			for i := range in {
				in[i] = 0
			}
		}()
	}
	var so, se capBuf
	cmd.Stdout, cmd.Stderr = &so, &se
	runErr := cmd.Run()
	for i := range args { // string copies cannot be wiped; at least drop the references
		args[i] = ""
	}
	code := 0
	if runErr != nil {
		var ee *exec.ExitError
		if errors.As(runErr, &ee) {
			code = ee.ExitCode()
		} else {
			code = -1
		}
		if ctx.Err() != nil {
			code = -2
		}
	}
	cut := func(b []byte, trunc bool) (string, bool) { // filter first, truncate afterwards
		r := execx.Redact(b, all)
		if len(r) > maxOut {
			return string(r[:maxOut]), true
		}
		return string(r), trunc
	}
	var t1, t2 bool
	resp = ExecResp{ExitCode: code}
	resp.Stdout, t1 = cut(so.b.Bytes(), so.trunc)
	resp.Stderr, t2 = cut(se.b.Bytes(), se.trunc)
	resp.Truncate = t1 || t2
	if runErr != nil && code < 0 {
		resp.Stderr += "\n" + string(execx.Redact([]byte(runErr.Error()), all))
	}
	k.E.Audit.Record(audit.Event{Via: req.via, Peer: req.peer, Session: req.session, Result: "exec", Secret: strings.Join(names, ","), Reason: fmt.Sprintf("%s -> %s (exit %d)", cmdLine(req.Argv), path, code)})
	return resp, nil
}

// FillReq: "consigne fill".
type FillReq struct {
	Secret        string `json:"secret"`
	CDP           string `json:"cdp"`
	Selector      string `json:"selector"`
	PageURLPrefix string `json:"page_url_prefix,omitempty"`
	via           string
	peer          string
	session       string
}

// FillResp: never the value.
type FillResp struct {
	Origin string `json:"origin"`
	Type   string `json:"field_type"`
}

// Fill writes a secret into a browser page field (CDP), if the page host is in the rule.
func (k *Core) Fill(req FillReq) (FillResp, error) {
	var out FillResp
	if req.via == viaAgent && k.AgentExecOff {
		return out, k.refuseAgentLane("fill", []string{req.Secret}, req.peer, req.session)
	}
	if req.via == viaAgent {
		if err := k.agentSpaceBlocked("fill", []string{req.Secret}, req.peer, req.session); err != nil {
			return out, err
		}
	}
	k.mu.Lock()
	if k.v == nil || !k.v.Unlocked() {
		k.mu.Unlock()
		return out, errors.New("vault locked")
	}
	var meta *model.SecretMeta
	for i := range k.c.Meta.Secrets {
		if k.c.Meta.Secrets[i].Name == req.Secret {
			m := k.c.Meta.Secrets[i]
			meta = &m
		}
	}
	var val []byte
	if meta != nil && meta.Sign == "" {
		val = append([]byte(nil), k.c.Values[req.Secret].Bytes()...)
	}
	k.mu.Unlock()
	defer func() {
		for i := range val {
			val[i] = 0
		}
	}()
	deny := func(why string) (FillResp, error) {
		k.E.Audit.Record(audit.Event{Via: req.via, Peer: req.peer, Session: req.session, Result: "fill-denied", Secret: req.Secret, Reason: cleanText(why, 200)})
		return out, errors.New("fill refused: " + why)
	}
	switch {
	case meta == nil:
		return deny("unknown secret")
	case meta.Sign != "":
		return deny("composite secret not supported")
	case len(meta.Rule.FillAllowHosts) == 0:
		return deny("no page host allowed for this secret (consigne update " + req.Secret + " --fill-allow-host HOST)")
	case req.via == viaAgent && (len(meta.Rule.FillCDP) == 0 || meta.Rule.FillCDPAny):
		return deny("agent path: the rule must fix the CDP target (--fill-cdp) and not be in --fill-cdp-any")
	}
	if req.via == viaAgent {
		if !k.acquireAgentSlot() {
			return deny("too many simultaneous exec/fill on the agent path")
		}
		defer k.releaseAgentSlot()
	}
	endpoint := req.CDP
	var verify func(host, port string) error
	switch {
	case len(meta.Rule.FillCDP) > 0: // endpoint fixed by the human in the rule: the caller does not choose
		if endpoint == "" {
			endpoint = meta.Rule.FillCDP[0]
		}
		if !contains(meta.Rule.FillCDP, strings.TrimRight(endpoint, "/")) {
			return deny("CDP endpoint outside those fixed by the rule (fill-cdp)")
		}
	case meta.Rule.FillCDPAny: // explicit option: no process check
	default: // the caller chooses: the listening process must be a known browser, before any value is sent
		verify = cdp.VerifyListener
	}
	res, err := cdp.Fill(cdp.Request{CDP: endpoint, Selector: req.Selector, PageURLPrefix: req.PageURLPrefix, AllowHosts: meta.Rule.FillAllowHosts, FieldTypes: meta.Rule.FillFieldTypes, Value: val, Verify: verify})
	if err != nil {
		msg := string(execx.Redact([]byte(err.Error()), [][]byte{val}))
		k.E.Audit.Record(audit.Event{Via: req.via, Peer: req.peer, Session: req.session, Result: "fill-denied", Secret: req.Secret, Host: res.Origin, Reason: cleanText(msg, 200)})
		return out, errors.New("fill : " + msg)
	}
	k.E.Audit.Record(audit.Event{Via: req.via, Peer: req.peer, Session: req.session, Result: "fill", Secret: req.Secret, Host: res.Origin, Reason: "field " + res.Type + " filled via CDP (value not read)"})
	return FillResp{Origin: res.Origin, Type: res.Type}, nil
}
