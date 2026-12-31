---
"@agentproto/consigne": minor
---

Harden the optional remote relay listener (`serve --listen-remote`): `OPTIONS *` is no longer answered, an unknown session is refused before the request body is read, reads are bounded (`ReadTimeout`) and connections are capped. Requests ask upstreams for `Accept-Encoding: identity` and compressed responses are refused (fail-closed). SSE events are scrubbed in full and flushed as soon as each complete event arrives (single event capped); WebSocket extensions (permessage-deflate) are stripped and upstream frames are decoded, scrubbed and re-encoded with recalculated lengths (fragmented messages reassembled). Stop relaying the caller's own `Authorization`/`Cookie`: only the headers the policy actually consumed for the request reach the upstream.
