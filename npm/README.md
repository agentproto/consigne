# @agentproto/consigne

Blind secrets broker for agents. Agents only ever hold fake tokens; the real key lives in an encrypted vault and travels only to the host a rule allows (read-only by default), with a hash-chained audit log.

This npm package is a thin launcher for the `consigne` binary (Go, standard library only). It does not download anything: build the binary from source, put it on `PATH` or set `CONSIGNE_BIN`.

License: Apache-2.0.
