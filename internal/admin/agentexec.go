package admin

import (
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/agentproto/consigne/internal/audit"
)

// DefaultAgentExecOff computes the default of serve --agent-exec.
//
// Rule: agent-lane exec and fill are OFF by default when --agent-uid names at least one UID different from the
// UID the daemon runs under (system-service case: a dedicated user runs the daemon, another user is the agent).
// Otherwise (no --agent-uid, or every listed UID is the daemon's own) they are ON, which keeps single-user setups
// working. An explicit --agent-exec on|off always wins.
func DefaultAgentExecOff(daemonUID int, agentUIDs []int) bool {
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
func (k *Core) refuseAgentLane(op string, names []string) error {
	k.E.Audit.Record(audit.Event{Via: viaAgent, Result: op + "-denied", Secret: strings.Join(names, ","), Reason: agentExecOffReason})
	return errors.New(op + " refused: " + agentExecOffReason)
}

// ApprovalRulesPresent reports whether the unlocked vault holds a rule or state that requires a human approval
// before use. Per-secret approval does not exist yet: this function is the single place that will answer once it
// lands, and serve calls it to refuse "--agent-exec on" when approval is required, because an exec run under the
// daemon's UID can read the whole state and would bypass any approval. Until then it reports false.
func (k *Core) ApprovalRulesPresent() bool { return false }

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
