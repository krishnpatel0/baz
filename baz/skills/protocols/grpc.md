---
name: grpc
description: gRPC and gRPC-Web APIs — discovering services via reflection or client bundles, calling methods with grpcurl, and testing authorization, injection and metadata handling per method
---

# gRPC / gRPC-Web

gRPC endpoints are APIs like any other, but tooling-blind scanners skip them,
so authorization bugs survive longer. Each RPC method is an endpoint: test it
for missing auth, IDOR in message fields, injection, and over-exposed methods
(admin/internal services left on the public listener).

## Attack surface

- HTTP/2 services on 443/50051/8443/9090 with `content-type: application/grpc`; responses carry `grpc-status` trailers.
- gRPC-Web from browsers: `content-type: application/grpc-web(+proto|-text)`, paths like `/package.Service/Method`, often behind Envoy.
- Mobile apps (most common place for gRPC in bug bounty) — protos compiled into the APK/IPA (see `mobile/android_apps`, `mobile/ios_apps`).
- Connect protocol (`application/connect+json`) — same RPCs, JSON over HTTP.

## Discovery

```bash
# grpcurl is preinstalled
grpcurl -insecure target.com:443 list                         # server reflection
grpcurl -insecure target.com:443 describe package.UserService
grpcurl -insecure target.com:443 describe package.GetUserRequest
```

| Situation | How to get the schema |
|---|---|
| Reflection enabled | `list` / `describe` above — reflection on prod is itself worth noting (low) |
| gRPC-Web front end | search JS bundles for `/package.Service/` paths and generated `*_pb.js` code (`proto.package.Msg.prototype`), see `reconnaissance/javascript_analysis` |
| Mobile app | extract `.proto` descriptors: Android — `jadx` the APK, look for classes extending `GeneratedMessageLite`; `pbtk` extracts descriptors from binaries |
| Nothing | decode captured traffic: strip the 5-byte gRPC frame header and decode without a schema (below) to see field numbers and types |

Proxying: Burp/Caido see gRPC-Web fine; for native gRPC use `grpcurl` directly.
There is no `protoc` in the sandbox; `blackboxprotobuf` (in the venv) decodes
and re-encodes without a schema, which is all you need to tamper an id field:

```python
# /app/.venv/bin/python
import blackboxprotobuf, struct
body = open("body.bin", "rb").read()[5:]            # drop the gRPC frame header
msg, typedef = blackboxprotobuf.decode_message(body)
print(msg)                                          # {'1': 1234, '2': {'1': b'...'}}
msg["1"] = 1235                                     # e.g. swap the object id
out = blackboxprotobuf.encode_message(msg, typedef)
open("tampered.bin", "wb").write(b"\x00" + struct.pack(">I", len(out)) + out)
```

## Tests — probe and signal

| Probe | Vulnerable signal |
|---|---|
| Call every method **without** `authorization` metadata | `grpc-status: 0` with data — missing auth (interceptors often applied to some services only) |
| Call with a low-privilege user's token: `grpcurl -H 'authorization: Bearer A' -d '{"user_id":"V"}' t:443 pkg.UserService/GetUser` | other user's data — BOLA (see `idor`) |
| Admin/internal services listed by reflection (`AdminService`, `InternalService`, `Debug`, `grpc.health`, `grpc.channelz`) | callable from outside |
| Unknown / extra fields: send field numbers that exist in the server's message but not the client's (from descriptors) | privileged fields accepted (`role`, `is_admin`) — mass assignment |
| Field types: negative/huge ints, empty strings, repeated fields with thousands of items | logic errors, DoS (bounded tests only) |
| Injection in string fields | SQL/NoSQL/command injection — same probes as REST, delivered via `-d` |
| Metadata injection: `x-user-id`, `x-forwarded-for`, `x-internal`, `x-tenant-id` headers | backend trusts gateway-set metadata → identity spoofing |
| gRPC-Web vs native: same method through Envoy (`/pkg.Svc/Method`) and directly | auth enforced at one, not the other |
| `grpc-status: 13`/`2` errors | stack traces in `grpc-message` (information disclosure) |

## Real-world patterns

`search_disclosed_reports(query="grpc")` — few public reports; Stripe #1369191 (insecure local
gRPC server in a CLI). Most gRPC findings are filed under IDOR/authentication; search
those classes with `query="mobile api"` too.

## Proof standard

- The exact `grpcurl` (or decoded gRPC-Web) request and response, the token/identity used, and the other account's data or the privileged action. Include the service descriptor so the triager can reproduce.

## Anti-patterns

- Reporting enabled reflection or the health service alone as high.
- Load testing streaming RPCs.
- Claiming "unauthenticated" when the method returns only public data.
