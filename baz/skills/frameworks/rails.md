---
name: rails
description: Ruby on Rails targets — secret_key_base leaks and cookie forgery, dynamic render/file disclosure, strong-parameter and nested-attribute mass assignment, Ransack filters, ActiveStorage, ActionCable and unsafe YAML/Marshal
---

# Ruby on Rails

## Fingerprint

`_<app>_session` cookies (`--` separated base64 + digest, or encrypted in Rails ≥ 5.2),
`X-Request-Id`/`X-Runtime` headers, `authenticity_token` in forms, `csrf-token`
meta tag, `/rails/active_storage/`, `/cable`, Turbo/Stimulus (`data-turbo`),
error pages "We're sorry, but something went wrong".

## High-value checks

| Probe | Vulnerable signal | Next |
|---|---|---|
| Development error pages: `/rails/info/properties`, `/rails/info/routes`, `/rails/mailers`, a bad route with `Accept: text/html` | full routes list, env, source excerpts, web console | `information_disclosure`; routes feed every other test |
| `secret_key_base` from `config/secrets.yml`, `config/master.key`, `credentials.yml.enc`+key, `.env`, public repo, error page | key leaked | forge session cookie (sign/encrypt `{"user_id":<id>}` / Warden `warden.user.user.key`) → login as any user; on apps with `:marshal` cookie serializer → RCE via Marshal gadget |
| `render params[:template]`, `render file:` with input (CVE-2016-0752 style), `?template=../../../../etc/passwd`, `Accept: ../../../../../../etc/passwd{{` (CVE-2019-5418) | file content in response | `path_traversal_lfi_rfi` |
| Mass assignment: nested attributes `user[role]=admin`, `user[account_attributes][id]=<other>`, `user[memberships_attributes][0][role]=owner`, `permit!` in code | privileged fields set; nested records of other users attached/modified | `mass_assignment` |
| Ransack search params `q[...]` | filter on hidden attributes (`q[reset_password_token_start]=a`) | `orm_leak` |
| `find_by(params[:token])` / `where(token: params[:token])` with `token[]=` or JSON `{"token":{"$..."}}`/`{}` | type confusion — returns first record | `type_juggling` |
| `/rails/active_storage/blobs/redirect/<signed_id>/file` | signed ids leaked in pages of other users; direct-upload endpoint `/rails/active_storage/direct_uploads` usable without auth | file access/upload |
| `/cable` ActionCable | channel subscriptions to other users' streams (`stream_from "user_#{params[:id]}"`) | `protocols/websocket` |
| YAML/Marshal: `YAML.load` on uploads/params (Psych < 4 unsafe by default), `Marshal.load` of cookies/cache | deserialization RCE | `insecure_deserialization` |
| `redirect_to params[:url]`, `redirect_back` with `Referer` | open redirect (Rails 7 raises on external hosts unless `allow_other_host`) | `open_redirect` |
| `html_safe`, `raw`, `<%==` with input | XSS | `xss` |
| `Model.where("name = '#{params[:q]}'")`, `order(params[:sort])`, `pluck`, `calculate` with input | SQL injection (order/pluck are classic) | `sql_injection` |
| Devise: confirmable/reset flows, `config.paranoid`, recoverable token reuse; `devise_token_auth` multiple-token headers | ATO patterns | `account_takeover` |
| Sidekiq Web `/sidekiq`, Flipper `/flipper`, RailsAdmin `/admin`, ActiveAdmin | dashboards without auth | |

Forge a legacy signed cookie (Rails < 5.2, `SHA1` digest) for proof on your
own session — tools: `rails-cookie-decrypt`-style scripts using
`ActiveSupport::KeyGenerator` (`pbkdf2_hmac_sha1(secret_key_base, "signed cookie" | "authenticated encrypted cookie", 1000)`).

## Real-world patterns

`search_disclosed_reports(query="rails secret_key_base")`, `query="rails render file"`, `query="nested attributes"`:
review the hits for Rails-specific chains; GitLab reports (Rails app) are a rich
source — `search_disclosed_reports(query="gitlab", program="gitlab")`.

## Proof standard

- Key leaks: decrypt/verify your own session cookie with the key, then forge a cookie for your second account's id and show `/me` as that account. Describe RCE only with version and serializer evidence.
- File disclosure: one harmless file (`/etc/hostname`, app `Gemfile`) is enough; don't dump secrets beyond proof.
- Mass assignment / authorization: two accounts, before/after state.

## Anti-patterns

- Reporting `X-Runtime`, the Rails error page or `authenticity_token` presence.
- Assuming Marshal RCE on Rails ≥ 7 apps using the default JSON cookie serializer.
- Testing the cookie forgery against real users' ids.
