#!/usr/bin/env node
// Thin launcher: runs the `consigne` binary found in CONSIGNE_BIN or on PATH.
// It never downloads anything and never reads secrets.
import { spawnSync } from "node:child_process"
import { accessSync, constants } from "node:fs"
import { delimiter, join } from "node:path"

function find() {
  if (process.env.CONSIGNE_BIN) return process.env.CONSIGNE_BIN
  for (const dir of (process.env.PATH ?? "").split(delimiter)) {
    const p = join(dir, "consigne")
    if (p === process.argv[1]) continue
    try {
      accessSync(p, constants.X_OK)
      return p
    } catch {}
  }
  return null
}

const bin = find()
if (!bin) {
  console.error("consigne: binary not found. Build it from source (Go, standard library only):\n  git clone https://github.com/agentproto/consigne && cd consigne && go build -trimpath -o consigne ./cmd/consigne\nthen put it on PATH or set CONSIGNE_BIN.")
  process.exit(127)
}
const r = spawnSync(bin, process.argv.slice(2), { stdio: "inherit" })
process.exit(r.status ?? 1)
