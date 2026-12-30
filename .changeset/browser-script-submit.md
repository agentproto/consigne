---
"@agentproto/consigne": minor
---

`add --browser` takes `--submit post|script`. The default, and every existing enrollment, stays `post`: only a POST form is filled. With `script`, a form of another method is filled too, for sign-in pages whose script sends the request. All other checks are unchanged. The bit is set by the person enrolling and is shown in the listing.

While filling a non-POST form, `script` also guards against a native submission: if the page does not call `preventDefault`, the submission is cancelled and both fields are emptied. Not covered: `form.submit()`, which fires no event, and a page handler that stops the event before the guard runs (`stopImmediatePropagation`, or `stopPropagation` in the capture phase). Scripts of the authorized page are trusted for that origin.
