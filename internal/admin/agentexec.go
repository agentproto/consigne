package admin

import (
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/agentproto/consigne/internal/audit"
	"github.com/agentproto/consigne/internal/model"
)

// DefaultAgentExecOff computes the default of serve --agent-exec.
//
// Rule: agent-lane exec and fill are OFF by default when
//   - the public socket (0666) is enabled and --agent-uid is empty: any local user can then reach it, so any caller
//     may be a UID other than the daemon's; or
//   - --agent-uid names at least one UID different from the UID the daemon runs under (dedicated service user).
//
// Otherwise (private socket only, or every listed UID is the daemon's own) they are ON, which keeps single-user
// setups working. An explicit --agent-exec on|off always wins.
func DefaultAgentExecOff(daemonUID int, agentUIDs []int, publicSocket bool) bool {
	if publicSocket && len(agentUIDs) == 0 {
		return true
	}
	for _, u := range agentUIDs {
		if u != daemonUID {
			return true
		}
	}
	return false
}

// agentExecOffReason: the refusal reason when agent-lane exec and fill are closed.
const agentExecOffReason = "agent-lane exec and fill are disabled (serve --agent-exec off)"

// refuseAgentLane records an audit event (no value, no argument) and returns the refusal error. Only the secret
// names are logged.
func (k *Core) refuseAgentLane(op string, names []string, peer, session string) error {
	// Same cap as every other agent-lane refusal (30 per minute, then one summary line): a client cannot flood the log.
	k.logAgent(true, audit.Event{Peer: peer, Session: session, Result: op + "-denied", Secret: cleanText(strings.Join(names, ","), 300), Reason: agentExecOffReason})
	return errors.New(op + " refused: " + agentExecOffReason)
}

// ruleRequiresApproval: does this rule require a human approval before use? Per-secret approval is not implemented
// yet, so no rule does. This is the single predicate that will answer once it lands; the checks below already use it.
// It is a variable only as a test seam: production code must never reassign it.
var ruleRequiresApproval = func(model.Rule) bool { return false }

const approvalWithExecOn = "agent-lane exec and fill are enabled (--agent-exec on) and an exec runs under the daemon's UID with access to the state, which would bypass an approval requirement; use --agent-exec off"

// ApprovalRulesPresent reports whether the unlocked vault holds a rule that requires approval: a per-secret rule
// or a space with the approval policy.
func (k *Core) ApprovalRulesPresent() bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.approvalPresentLocked()
}

func (k *Core) approvalPresentLocked() bool {
	if k.c == nil {
		return false
	}
	if k.spaceApprovalPresentLocked() {
		return true
	}
	for i := range k.c.Meta.Secrets {
		if ruleRequiresApproval(k.c.Meta.Secrets[i].Rule) {
			return true
		}
	}
	return false
}

// checkApprovalWriteLocked refuses (with an audit record) a write of a rule that requires approval while the
// agent lane may exec/fill. k.mu held.
func (k *Core) checkApprovalWriteLocked(name string, rule model.Rule) error {
	if k.AgentExecOff || !ruleRequiresApproval(rule) {
		return nil
	}
	k.E.Audit.Record(audit.Event{Result: "approval-denied", Secret: name, Reason: "rule write refused: " + approvalWithExecOn})
	return errors.New("refused: the rule of " + name + " requires approval, but " + approvalWithExecOn)
}

// execWorkDir creates the private working directory of an exec: empty, 0700, owned by the daemon, under the
// system temporary directory and never under the state directory (which holds the vault and may hold the
// passphrase file). The caller removes it.
func (k *Core) execWorkDir() (string, error) {
	cwd, err := os.MkdirTemp(os.TempDir(), "consigne-exec-")
	if err != nil {
		return "", errors.New("exec: cannot create the working directory")
	}
	if underDir(cwd, k.Dir) {
		os.RemoveAll(cwd)
		return "", errors.New("exec: the temporary directory is inside the state directory; set TMPDIR elsewhere")
	}
	return cwd, nil
}

// underDir: is p equal to or inside dir (symbolic links resolved)?
func underDir(p, dir string) bool {
	p, dir = realPath(p), realPath(dir)
	rel, err := filepath.Rel(dir, p)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}
