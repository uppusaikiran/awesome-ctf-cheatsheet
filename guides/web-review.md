# Web and secure code review

Use supplied HTTP exchanges or sample source to trace how a request is handled. Record the actual response and the part of the code or configuration that explains it.

## Read a saved exchange

A synthetic session response might contain these headers:

```http
HTTP/1.1 200 OK
Content-Type: application/json
Cache-Control: no-store
Set-Cookie: session=example; Path=/; Secure; HttpOnly; SameSite=Lax
```

`Secure` constrains cookie delivery to secure contexts, `HttpOnly` prevents access through browser script APIs, and `SameSite=Lax` constrains when browsers send the cookie across sites. To review a saved response, check the redirect sequence and where the cookie was set. A response code alone tells you little about the authorization decision.

## Review an authorization decision

For a sample handler that reads documents, identify:

1. How the server establishes the requester’s identity.
2. Where it decides whether that identity can read the selected document.
3. What it logs for permitted and denied requests, and whether the log excludes secrets.

Document the decision with a code reference and the expected behavior for someone who owns the document, someone who lacks access, and an unauthenticated requester. Review input handling where data crosses into a database or template. Check for parameterized queries and context-appropriate output encoding.

See the [MDN cookie header reference](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie) and [OWASP authorization guidance](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html).
