---
"@agentproto/consigne": minor
---

`add --browser` takes `--submit post|script`. The default, and every existing enrollment, stays `post`: only a POST form is filled. With `script`, a form of another method is filled too, for sign-in pages whose script sends the request. The bit is set by the person enrolling and is shown in the listing.

In `script` mode, Consigne switches the form, and any `formmethod` attribute of its controls, to POST before filling. A native submission then carries the values in the request body to the authorized origin, not in the address. Remaining limit: a script of the page can read the fields or set the method back to GET. Scripts of the authorized page are trusted for that origin.

A dialog form sends nothing, so it is never switched to POST: in `script` mode the fill is refused if the form's method, or the `formmethod` of one of its controls, is `dialog`.

In both modes, the fill is now refused if a control of the form has a `formaction` of another origin or a `formtarget` other than `_self`, or if the document has a `<base>` element whose `target` is neither empty nor `_self`. In `post` mode, it is also refused if a control has a `formmethod` other than `post`. The form's method is now read from the form itself, so a POST form with a field named `method` is accepted.
