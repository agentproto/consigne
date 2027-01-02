---
"@agentproto/consigne": patch
---

A secret with path prefixes now refuses a request path that has a `.` or `..` segment, plain or percent-encoded.
