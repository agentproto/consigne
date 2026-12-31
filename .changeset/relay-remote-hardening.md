---
"@agentproto/consigne": minor
---

Harden the optional remote relay listener (`serve --listen-remote`): `OPTIONS *` is no longer answered, an unknown session is refused before the request body is read, reads are bounded (`ReadTimeout`) and connections are capped. Scrub SSE responses and upstream WebSocket frames, and stop relaying the caller's own `Authorization`/`Cookie` when the policy did not use them.
