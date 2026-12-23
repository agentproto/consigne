package admin

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/agentproto/consigne/internal/model"
)

func TestDefaultAgentExecOff(t *testing.T) {
	for _, c := range []struct {
		uid  int
		list []int
		off  bool
		pub  bool
	}{
		{501, nil, false, false},
		{501, []int{501}, false, false},
		{501, []int{502}, true, false},
		{501, []int{501, 502}, true, false},
		{0, []int{501}, true, false},
		{501, nil, true, true},
		{501, []int{501}, false, true},
	} {
		if got := DefaultAgentExecOff(c.uid, c.list, c.pub); got != c.off {
			t.Errorf("uid %d list %v: got %v want %v", c.uid, c.list, got, c.off)
		}
	}
}

func execOffCore(t *testing.T) (*Core, string) {
	echo := lookEcho(t)
	k := newCore(t)
	r := rule0
	r.ExecArgv = true
	r.ExecAllow = []string{echo + ":hi {SECRET}"}
	if _, err := k.AddOpts("acct/pwd", []byte("secret-value-agent"), r, AddOpts{}); err != nil {
		t.Fatal(err)
	}
	return k, echo
}

func TestAgentExecOffRefusesBothSockets(t *testing.T) {
	k, echo := execOffCore(t)
	k.AgentExecOff = true
	eb, _ := json.Marshal(ExecReq{Secrets: []string{"acct/pwd"}, Argv: []string{echo, "hi", "{acct/pwd}"}})
	fb, _ := json.Marshal(FillReq{Secret: "acct/pwd", CDP: "http://127.0.0.1:1", Selector: "input"})
	for name, h := range map[string]func() *Core{"private": func() *Core { return k }, "public": func() *Core { return k }} {
		for path, body := range map[string][]byte{"/v1/exec": eb, "/v1/fill": fb} {
			logBuf.Reset()
			rr := httptest.NewRecorder()
			req := httptest.NewRequest("POST", path, strings.NewReader(string(body)))
			if name == "private" {
				h().AgentHandler().ServeHTTP(rr, req)
			} else {
				h().PublicAgentHandler().ServeHTTP(rr, req)
			}
			if rr.Code != 400 || !strings.Contains(rr.Body.String(), "--agent-exec off") {
				t.Fatalf("%s %s: %d %s", name, path, rr.Code, rr.Body)
			}
			op := strings.TrimPrefix(path, "/v1/")
			log := logBuf.String()
			if !strings.Contains(log, `"result":"`+op+`-denied"`) || !strings.Contains(log, "acct/pwd") {
				t.Fatalf("%s %s: no audit record: %s", name, path, log)
			}
			if strings.Contains(log, "secret-value") || strings.Contains(rr.Body.String(), "secret-value") {
				t.Fatal("value leaked")
			}
		}
	}
}

func TestAgentExecOnAllowed(t *testing.T) {
	k, echo := execOffCore(t)
	k.AgentExecOff = false
	b, _ := json.Marshal(ExecReq{Secrets: []string{"acct/pwd"}, Argv: []string{echo, "hi", "{acct/pwd}"}})
	rr := httptest.NewRecorder()
	k.PublicAgentHandler().ServeHTTP(rr, httptest.NewRequest("POST", "/v1/exec", strings.NewReader(string(b))))
	if rr.Code != 200 || !strings.Contains(rr.Body.String(), "hi ***") {
		t.Fatalf("%d %s", rr.Code, rr.Body)
	}
}

func TestAdminLaneUnaffectedByAgentExecOff(t *testing.T) {
	k, echo := execOffCore(t)
	k.AgentExecOff = true
	resp, err := k.Exec(ExecReq{Secrets: []string{"acct/pwd"}, Argv: []string{echo, "hi", "{acct/pwd}"}})
	if err != nil || !strings.Contains(resp.Stdout, "hi ***") {
		t.Fatalf("admin exec: %v %+v", err, resp)
	}
	if _, err := k.Fill(FillReq{Secret: "acct/pwd", CDP: "http://127.0.0.1:1", Selector: "input"}); err != nil && strings.Contains(err.Error(), "--agent-exec") {
		t.Fatalf("admin fill refused by the agent switch: %v", err)
	}
}

func TestExecWorkDirOutsideState(t *testing.T) {
	pwd := "/bin/pwd"
	if _, err := os.Stat(pwd); err != nil {
		t.Skip("pwd absent")
	}
	k := newCore(t)
	r := rule0
	r.ExecAllow = []string{pwd}
	k.AddOpts("cwd/test", []byte("long-enough-value"), r, AddOpts{})
	resp, err := k.Exec(ExecReq{StdinSecret: "cwd/test", Argv: []string{pwd}})
	if err != nil {
		t.Fatal(err)
	}
	got := strings.TrimSpace(resp.Stdout)
	if underDir(got, k.Dir) || !strings.HasPrefix(got, realPath(os.TempDir())+"/consigne-exec-") {
		t.Fatalf("working directory: %q (state %q)", got, k.Dir)
	}
	if _, err := os.Stat(got); err == nil {
		t.Fatal("working directory not removed")
	}
	// TMPDIR pointing into the state: refused rather than used.
	t.Setenv("TMPDIR", k.Dir)
	if _, err := k.Exec(ExecReq{StdinSecret: "cwd/test", Argv: []string{pwd}}); err == nil || !strings.Contains(err.Error(), "state directory") {
		t.Fatalf("expected refusal, got %v", err)
	}
}

func TestApprovalHookDefault(t *testing.T) {
	if newCore(t).ApprovalRulesPresent() {
		t.Fatal("no approval concept yet")
	}
}

func withApprovalRule(t *testing.T) {
	old := ruleRequiresApproval
	ruleRequiresApproval = func(r model.Rule) bool { return r.ExecArgv }
	t.Cleanup(func() { ruleRequiresApproval = old })
}

func TestApprovalRefusedWithExecOn(t *testing.T) {
	k := newCore(t)
	withApprovalRule(t)
	appr := rule0
	appr.ExecArgv = true

	// write: add and update refused while exec is on, with an audit record
	k.AgentExecOff = false
	logBuf.Reset()
	if _, err := k.AddOpts("p/e/a", []byte("long-enough-value"), appr, AddOpts{}); err == nil || !strings.Contains(err.Error(), "--agent-exec off") {
		t.Fatalf("add: %v", err)
	}
	if !strings.Contains(logBuf.String(), `"result":"approval-denied"`) || strings.Contains(logBuf.String(), "long-enough-value") {
		t.Fatalf("audit: %s", logBuf.String())
	}
	if _, err := k.AddOpts("p/e/b", []byte("long-enough-value"), rule0, AddOpts{}); err != nil {
		t.Fatal(err)
	}
	if _, err := k.UpdateRule("p/e/b", appr, true); err == nil || !strings.Contains(err.Error(), "requires approval") {
		t.Fatalf("update: %v", err)
	}
	// with exec off the same writes pass
	k.AgentExecOff = true
	if _, err := k.AddOpts("p/e/a", []byte("long-enough-value"), appr, AddOpts{}); err != nil {
		t.Fatalf("add with exec off: %v", err)
	}

	// unlock: a vault holding an approval rule cannot be unlocked with exec on
	k.AgentExecOff = false
	k.Lock()
	logBuf.Reset()
	if err := k.Unlock([]byte("test passphrase 123")); err == nil || !strings.Contains(err.Error(), "unlock refused") {
		t.Fatalf("unlock: %v", err)
	}
	if k.Unlocked() || !strings.Contains(logBuf.String(), `"result":"unlock-refused"`) {
		t.Fatalf("still unlocked or no audit: %s", logBuf.String())
	}
	k.AgentExecOff = true
	if err := k.Unlock([]byte("test passphrase 123")); err != nil {
		t.Fatalf("unlock with exec off: %v", err)
	}
}

func TestAgentExecOffDenialsAreCapped(t *testing.T) {
	k, echo := execOffCore(t)
	k.AgentExecOff = true
	logBuf.Reset()
	for i := 0; i < 100; i++ {
		if _, err := k.Exec(ExecReq{Secrets: []string{"acct/pwd"}, Argv: []string{echo}, via: viaAgent}); err == nil {
			t.Fatal("exec accepted")
		}
		if _, err := k.Fill(FillReq{Secret: "acct/pwd", via: viaAgent}); err == nil {
			t.Fatal("fill accepted")
		}
	}
	n := strings.Count(logBuf.String(), "-denied")
	if n == 0 || n > 30 {
		t.Fatalf("%d denial lines, want 1..30", n)
	}
}
