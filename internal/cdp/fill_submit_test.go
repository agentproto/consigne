package cdp

import (
	"encoding/json"
	"os/exec"
	"strings"
	"testing"
)

// runCheck evaluates the in-page check against a minimal stand-in document and
// returns its status. It runs the script itself, so it needs a JavaScript engine.
func runCheck(t *testing.T, method, action string, scripted bool) string {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not available to evaluate the in-page script")
	}
	args, err := json.Marshal([]any{[]string{}, []string{"password"}, "https://example.com", "#user", "a", scripted})
	if err != nil {
		t.Fatal(err)
	}
	quote := func(s string) string { b, _ := json.Marshal(s); return string(b) }
	script := `
var window={}; window.top=window;
var location={protocol:'https:',hostname:'example.com',origin:'https://example.com',port:''};
function HTMLFormElement(){}
Object.defineProperty(HTMLFormElement.prototype,'method',{get:function(){return this.m},set:function(v){this.m=v}});
Object.defineProperty(HTMLFormElement.prototype,'elements',{get:function(){return []}});
var form=new HTMLFormElement(); form.m=` + quote(method) + `; form.target=''; form.action=` + quote(action) + `;
var user={tagName:'INPUT',type:'text',form:form};
var document={querySelector:function(){return user},querySelectorAll:function(){return []}};
var field={tagName:'INPUT',form:form,isConnected:true,getRootNode:function(){return {querySelectorAll:function(){return []}}},getAttribute:function(){return 'password'}};
var check=` + checkJS + `;
process.stdout.write(check.apply(field,` + string(args) + `).s)`
	cmd := exec.Command(node, "-")
	cmd.Stdin = strings.NewReader(script)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	return string(out)
}

func TestCheckFormSubmitMode(t *testing.T) {
	const action = "https://example.com/session"
	for _, c := range []struct {
		method, action string
		scripted       bool
		want           string
	}{
		{"post", action, false, "ok"},
		{"get", action, false, "host"},
		{"get", action, true, "ok"},
		{"post", action, true, "ok"},
		// The declaration lifts the method requirement only.
		{"get", "https://other.example.com/session", true, "host"},
	} {
		if got := runCheck(t, c.method, c.action, c.scripted); got != c.want {
			t.Errorf("method=%s action=%s scripted=%v: %q, want %q", c.method, c.action, c.scripted, got, c.want)
		}
	}
}
