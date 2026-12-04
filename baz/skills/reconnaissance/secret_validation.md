---
name: secret_validation
description: Validating leaked credentials safely — identifying the key type, proving it is live with a read-only call, measuring its privilege, and reporting it without abusing it
---

# Leaked Secret Validation

A leaked key is a finding only when it is **live** and **privileged**. Triage
rejects "I found a string that looks like a key". Every secret you find — in JS,
GitHub, mobile apps, Docker images, `.env`/`.git` exposure, debug pages, error
messages, public buckets — goes through this procedure.

## Find

| Where | Tool |
|---|---|
| Files you downloaded (JS, APK contents, configs, dumps) | `trufflehog filesystem <dir> --only-verified --json` (verifies many detectors itself), `gitleaks detect --no-git -s <dir> -r leaks.json` |
| Git history (exposed `.git`, public repos of the org/employees) | `trufflehog git file://<repo> --only-verified`, `gitleaks detect -s <repo>` |
| Public code search | GitHub and Google dorks for the org (`search_dorks`), then fetch and scan |
| Live responses | grep proxy history: `list_requests` then `view_request` on responses with `key|token|secret|password` |

## Identify → validate (read-only, minimal)

Use the cheapest **identity/read** call that proves the key works. Never write,
delete, send messages, or spend money with someone else's key.

| Pattern | Service | Read-only validation | Privilege check |
|---|---|---|---|
| `AKIA[0-9A-Z]{16}` + secret | AWS | STS `GetCallerIdentity` — `curl --aws-sigv4` below (no AWS CLI in the sandbox) | `aws iam get-user`, `aws iam list-attached-user-policies --user-name X` (may be denied — that's data too); see `cloud/aws` |
| `ASIA...` + session token | AWS temporary | same, with `AWS_SESSION_TOKEN` | same |
| `AIza[0-9A-Za-z_-]{35}` | Google API | `curl 'https://maps.googleapis.com/maps/api/geocode/json?address=x&key=KEY'` and other API endpoints | which APIs answer; unrestricted billable APIs = impact |
| service-account JSON (`"type": "service_account"`) | GCP | token exchange script below (no gcloud in the sandbox); with gcloud: `gcloud auth activate-service-account --key-file k.json && gcloud projects list` | IAM roles; see `cloud/gcp` |
| `ghp_`, `gho_`, `ghs_`, `github_pat_` | GitHub | `curl -H "Authorization: token T" https://api.github.com/user` | `X-OAuth-Scopes` header; `GET /user/repos?visibility=private` count |
| `glpat-` | GitLab | `curl -H "PRIVATE-TOKEN: T" https://gitlab.com/api/v4/user` | `/personal_access_tokens/self` scopes |
| `xoxb-`, `xoxp-`, `xoxa-` | Slack | `curl -H "Authorization: Bearer T" https://slack.com/api/auth.test` | scopes in response headers; do **not** read messages beyond proving access |
| `https://hooks.slack.com/services/...` | Slack webhook | posting is the only test — it sends a message. Ask first / report unvalidated |
| `sk_live_`, `rk_live_` | Stripe secret/restricted | `curl https://api.stripe.com/v1/balance -u sk_live_X:` | account country/charges enabled; never create charges/refunds |
| `SG.` (69 chars) | SendGrid | `curl -H "Authorization: Bearer K" https://api.sendgrid.com/v3/scopes` | `mail.send` scope = phishing from their domain |
| `key-` (Mailgun), `AC...`/`SK...` (Twilio) | Mailgun / Twilio | `GET /v3/domains` / `GET /2010-04-01/Accounts/{SID}.json` with basic auth | sending capability; don't send |
| `xapp-`, `shpat_`, `shpss_` | Slack app / Shopify | Shopify: `GET /admin/api/2024-01/shop.json` with `X-Shopify-Access-Token` | store data access |
| `npm_` | npm | `npm whoami --registry https://registry.npmjs.org` with the token in `.npmrc` | publish rights on org packages = supply-chain critical |
| JWT (`eyJ...`) | app session/API | decode (`jwt_tool T`), check `exp`, call `/api/me` | whose identity and role |
| `-----BEGIN (RSA|OPENSSH|EC) PRIVATE KEY` | SSH/TLS/signing | match to a public key/host/cert (fingerprint compare) — do **not** log in to hosts | what it signs or opens |
| DB URLs `postgres://user:pass@host` | databases | only if the host is in scope: connect and run `select current_user` | stop there |
| Algolia (app id + key) | Algolia | `GET https://APPID-dsn.algolia.net/1/keys/KEY` with headers | `acl` contains `addObject`/`deleteIndex`/`editSettings` = write |
| Firebase web config | Firebase | not a secret by design — test the **rules** instead (`technologies/firebase`) |

For services not listed: `search_payload_reference(query="<service> api key", topic="api_key_leaks")`
returns a validation call for many more (KeyHacks-style).

### Without the cloud CLIs (not installed in the sandbox)

```bash
# AWS: STS GetCallerIdentity signed by curl itself (no permissions needed, logs nothing in the victim's data)
curl -s --aws-sigv4 "aws:amz:us-east-1:sts" --user "$AKID:$SECRET" \
     ${SESSION_TOKEN:+-H "x-amz-security-token: $SESSION_TOKEN"} \
     -d 'Action=GetCallerIdentity&Version=2011-06-15' https://sts.amazonaws.com/
#   -> <Arn>arn:aws:iam::<account>:user/<name></Arn>
```

```python
# GCP service-account JSON -> access token -> identity (pyjwt + cryptography are in /app/.venv/bin/python)
import json, time, jwt, requests, sys
k = json.load(open(sys.argv[1]))
now = int(time.time())
a = jwt.encode({"iss": k["client_email"], "scope": "https://www.googleapis.com/auth/cloud-platform.read-only",
                "aud": k["token_uri"], "iat": now, "exp": now + 600}, k["private_key"], algorithm="RS256")
t = requests.post(k["token_uri"], data={"grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer", "assertion": a}).json()
print(k["client_email"], k.get("project_id"), "token ok" if "access_token" in t else t)
```

Stop at identity. Enumerating permissions (`iam list-*`, `testIamPermissions`)
is still read-only, but do it only when the program allows using found
credentials; otherwise the identity plus where the key was found is the report.

## Real-world patterns

`search_disclosed_reports(query="api key leaked github")`, `query="token leaked javascript"`:

- Starbucks #716292 — JumpCloud API key in a public GitHub repo.
- Snapchat #396467, #911606 — GitHub token and JFrog Artifactory credentials leaked.
- Uber #591813 — leaked certificate gave API access to internal Phabricator.
- Grammarly #496937 — employee GitHub token in CI build logs.
- Mail.ru #1083543 — debug mode leaked AWS keys, SMTP, database and Django secret key.

## Proof standard

- Where you found it (URL/commit/file and line), the key redacted except for a prefix and the last 4 characters.
- The single validation request and its response showing it is live and **whose** it is (account id, org, project).
- The privilege it carries (scopes/policies/roles) and what an attacker could do with that privilege — described, not performed.
- Time of validation; mention you made no further use.

## Anti-patterns

- Reporting public-by-design keys: Stripe `pk_`, Google Maps browser keys with HTTP-referrer restrictions, Firebase web config, Sentry DSN, Algolia search-only keys, Mapbox public `pk.` tokens.
- Unverified regex hits (trufflehog `--only-verified` exists for a reason).
- Using a key to read customer data, send email/SMS, push code or create resources. Validate identity, report, stop.
- Keys belonging to a third party unrelated to the program (report to that vendor's program if they have one, not here).
