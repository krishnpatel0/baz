---
name: express
description: Node.js/Express targets — qs object injection and prototype pollution, NoSQL operator injection, JWT and session-secret misuse, path handling and static-file traversal, SSRF in fetch helpers, template engines and child_process sinks
---

# Express / Node.js

## Fingerprint

`X-Powered-By: Express`, `connect.sid` cookie (`s%3A` prefix = signed by
`cookie-parser`/`express-session`), default `Cannot GET /x` 404 text, error
stacks with `at Layer.handle`, `node_modules` paths. Frameworks on top: NestJS
(`frameworks/nestjs`), Next.js (`frameworks/nextjs`), Koa, Fastify, Hapi, Sails,
LoopBack, Meteor.

## High-value checks

| Probe | Vulnerable signal | Next |
|---|---|---|
| Query objects: `?user[$ne]=x`, `?id[]=1&id[]=2`, `?a[__proto__][x]=1` (Express uses `qs` with nesting by default) | operator objects reach the DB (NoSQL login bypass `username[$ne]=&password[$ne]=`), arrays change logic | `nosql_injection`, `type_juggling` |
| JSON body `{"__proto__":{"isAdmin":true}}`, `{"constructor":{"prototype":{"x":1}}}` to endpoints that merge/deep-assign (`lodash.merge`, `_.defaultsDeep`, `Object.assign` in loops, `hoek`, `deepmerge`) | later responses show polluted property (`{}` now has `x`), status-code or header gadgets (`{"__proto__":{"status":510}}`, `"json spaces"`) | `prototype_pollution` — use safe detection gadgets first |
| Pollution → RCE gadgets: `child_process` `shell`/`NODE_OPTIONS`/`env`, EJS `outputFunctionName`/`escapeFunction`, Pug `block`, Handlebars `compile` | command execution | only with permission; prove with a harmless marker |
| Errors: invalid JSON (`{"a":`), huge numbers, wrong types | stack trace with paths, package versions, sometimes env | `information_disclosure`; versions → `cve_queue` |
| `express.static` / `res.sendFile(req.query.f)` / `path.join(base, input)` | `..%2f..%2fetc/passwd`, `....//`, absolute paths with `sendFile` and no `root` option | `path_traversal_lfi_rfi` |
| JWT: `jsonwebtoken` with `algorithms` unset (old), secret from env default (`secret`, `changeme`, app name) | `jwt_tool -C -d wordlist` cracks HS256; `alg:none` or RS/HS confusion on old libs | `authentication_jwt` |
| `express-session`/`cookie-session` secret weak or leaked | forge `connect.sid`/session cookie (`cookie-signature` HMAC-SHA256) | ATO |
| `cors()` with `origin: true` / reflection and `credentials: true` | `cors_misconfiguration` |
| Template rendering with user-controlled template or options: `res.render(view, req.query)` | EJS/Pug/Handlebars options injection (e.g. `?settings[view options][outputFunctionName]=x;process.mainModule.require('child_process').execSync('id');s`) | `ssti` / RCE |
| `child_process.exec(` with input, `eval`, `vm` (not a sandbox), `new Function` | command/code injection | `rce`, `argument_injection` |
| `axios`/`node-fetch`/`got`/`request` on user URLs | SSRF; redirects followed by default; `localhost` blocklists bypassed with `0`, `[::]`, DNS | `ssrf`, `dns_rebinding` |
| `body-parser` limits, regexes on input (`/^(a+)+$/`) | ReDoS — single-threaded event loop blocks the whole server | DoS: report only with permission, prove with a small timing difference |
| `res.redirect(req.query.next)` | open redirect | `open_redirect` |
| Mongoose `find(req.body)` / `findOne({email: req.body.email})` | operator injection, `$where` JS execution on old MongoDB | `nosql_injection` |
| Socket.IO | auth only at HTTP layer; events trusted | `protocols/websocket` |

White-box: `opengrep` with Node rules, grep sinks
`exec\(|spawn\(|eval\(|Function\(|vm\.run|sendFile\(|res\.render\(|merge\(|\$where|unserialize\(`.
`retire --path` for vulnerable dependency versions.

## Real-world patterns

`search_disclosed_reports(query="prototype pollution express")`, `query="node.js rce"`,
`query="nosql injection login"` — the Node.js third-party modules program has hundreds of
library-level reports useful for finding the right gadget for a dependency version.

## Proof standard

- Show the exact request and the server-side effect (data returned, file contents, marker execution). For prototype pollution, prove pollution with a benign property visible in a later response before attempting any gadget.
- Version evidence for library CVEs, and reproduction rather than a dependency-list match.

## Anti-patterns

- Reporting `X-Powered-By: Express`.
- Prototype-pollution "RCE" claims without a working gadget on the target's actual dependency versions.
- ReDoS testing that degrades production.
- Pollution payloads that persist process-wide on shared production servers — use unique, harmless property names and say so in the report.
