---
name: laravel
description: Laravel/PHP targets — debug mode and Ignition, leaked APP_KEY to cookie/deserialization RCE, exposed .env/logs/Telescope/Horizon, mass assignment, Livewire and route-model binding authorization
---

# Laravel

## Fingerprint

`laravel_session` and `XSRF-TOKEN` cookies (both base64 JSON with `iv`,`value`,`mac`),
`/vendor/` paths, Livewire (`/livewire/`, `wire:` attributes), Inertia (`X-Inertia`
header, `data-page` JSON), the default 404/419 pages ("Page Expired" = CSRF).
`tech_detect` picks up most of these.

## High-value checks

| Probe | Vulnerable signal | Next |
|---|---|---|
| Trigger an error: `/nonexistent-route-xyz`, malformed JSON, array in a string param (`email[]=x`), `/_ignition/health-check` | Ignition/Whoops debug page with stack trace, env vars, DB credentials, `APP_KEY` | debug mode in production; extract secrets → `secret_validation` |
| `POST /_ignition/execute-solution` with `MakeViewVariableOptionalSolution` (Ignition < 2.5.2, Laravel < 8.4.2) | solution executes — CVE-2021-3129 chain to RCE via `phar://` log poisoning | reproduce with a harmless file write/marker only if allowed; version evidence first |
| `GET /.env`, `/.env.bak`, `/.env.example`, `/.env.production`, `/storage/logs/laravel.log`, `/storage/logs/laravel-YYYY-MM-DD.log` | config/secrets/logs with tokens, emails, SQL | `information_disclosure`, `secret_validation` |
| `/telescope`, `/telescope/requests`, `/horizon`, `/horizon/api/jobs/recent`, `/_debugbar/open`, `/log-viewer`, `/clockwork` | dashboards without auth: every request with headers/cookies, queued job payloads, queries | report the exposure (counts, field names, one redacted entry); never reuse a captured cookie or token |
| `APP_KEY` obtained (from `.env`, debug page, public repo) | decrypt any `laravel_session`/`XSRF-TOKEN` cookie; on apps using cookie serialization (Laravel ≤ 5.6.29 or `serialize: true` in custom code) forge a cookie with a `phpggc Laravel/RCE*` chain | RCE — critical; prove with decryption of your own cookie first |
| Mass assignment on models: add `is_admin`, `role`, `email_verified_at`, `team_id`, `user_id` to update/register requests | field persisted (models with `$guarded = []` or broad `$fillable`) | `mass_assignment` |
| Route-model binding: `/api/invoices/{invoice}` with other ids | object returned without a policy check (`authorize()`/`can` missing) | `idor` |
| Livewire: component state in `wire:snapshot`/`wire:initial-data`, calls to `/livewire/message/<component>` or `/livewire/update` | change locked/public properties (`userId`, `isAdmin`) or call public methods directly | authorization bypass; Livewire v3 checksum bypass CVEs on old versions — check version |
| `/api/*` routes without `auth:sanctum` middleware | data without token | |
| Signed URLs (`?signature=`) | signature not validated on some routes, or `expires` editable when only path is signed | access to downloads/verification links |
| Password reset | `Host`-based reset links when `APP_URL` is unset and the app uses `url()` from the request (see `account_takeover`) | |
| File uploads to `storage/app/public` via `storage:link` | `.php` upload executed under `/storage/` | `insecure_file_uploads` |
| Blade `{!! $var !!}` (from source/maps) | stored XSS | `xss` |
| Raw queries `DB::raw`, `whereRaw`, `orderByRaw` with input (white-box) | SQL injection | `sql_injection` |
| `/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php` | CVE-2017-9841 RCE on old exposed vendor dirs | |

Decrypt a Laravel cookie with a known key (proof of key validity on your own cookie):

```python
import base64, json, urllib.parse
from Crypto.Cipher import AES   # pip install pycryptodome
key = base64.b64decode(APP_KEY.removeprefix("base64:"))
c = json.loads(base64.b64decode(urllib.parse.unquote(COOKIE)))
pt = AES.new(key, AES.MODE_CBC, base64.b64decode(c["iv"])).decrypt(base64.b64decode(c["value"]))
print(pt[:-pt[-1]])
```

## Real-world patterns

`search_disclosed_reports(query="laravel debug")`, `query="laravel .env"`, `query="telescope"`:

- Starbucks #401098 — Laravel app log and configuration disclosure.
- MTN #2765259 — debug mode enabled on a Laravel instance.
- Search `query="ignition"` / `query="APP_KEY"` for RCE chains.

## Proof standard

- Debug/config exposure: the URL and a redacted excerpt proving secrets (key names + last 4 chars), plus validation of one secret.
- APP_KEY: decrypt **your own** session cookie to show the key is live; describe the RCE path with version evidence. Execute a gadget only with program permission and only a harmless marker.
- Authorization bugs: two accounts, the request as the low-privilege one returning or modifying the other's resource.

## Anti-patterns

- Reporting the 419 page, `laravel_session` cookie or Laravel version as findings.
- Running Ignition/phpggc RCE exploits blind against production.
- Downloading full `laravel.log` files with real user data beyond what proves exposure.
