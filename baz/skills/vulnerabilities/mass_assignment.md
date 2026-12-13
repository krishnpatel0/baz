---
name: mass-assignment
description: Mass assignment testing for unauthorized field binding and privilege escalation via API parameters
---

# Mass Assignment

Mass assignment binds client-supplied fields directly into models/DTOs without field-level allowlists. It commonly leads to privilege escalation, ownership changes, and unauthorized state transitions in modern APIs and GraphQL.

## Attack Surface

- REST/JSON, GraphQL inputs, form-encoded and multipart bodies
- Model binding in controllers/resolvers; ORM create/update helpers
- Writable nested relations, sparse/patch updates, bulk endpoints

## Reconnaissance

### Surface Map

- Controllers with automatic binding (e.g., request.json → model)
- GraphQL input types mirroring models; admin/staff tools exposed via API
- OpenAPI/GraphQL schemas: uncover hidden fields or enums
- Client bundles and mobile apps: inspect forms and mutation payloads for field names

### Parameter Strategies

- Flat fields: `isAdmin`, `role`, `roles[]`, `permissions[]`, `status`, `plan`, `tier`, `premium`, `verified`, `emailVerified`
- Ownership/tenancy: `userId`, `ownerId`, `accountId`, `organizationId`, `tenantId`, `workspaceId`
- Limits/quotas: `usageLimit`, `seatCount`, `maxProjects`, `creditBalance`
- Feature flags/gates: `features`, `flags`, `betaAccess`, `allowImpersonation`
- Billing: `price`, `amount`, `currency`, `prorate`, `nextInvoice`, `trialEnd`

### Shape Variants

- Alternate shapes: arrays vs scalars; nested JSON; objects under unexpected keys
- Dot/bracket paths: `profile.role`, `profile[role]`, `settings[roles][]`
- Duplicate keys and precedence: `{"role":"user","role":"admin"}`
- Sparse/patch formats: JSON Patch/JSON Merge Patch; try adding forbidden paths

### Encodings and Channels

- Content-types: `application/json`, `application/x-www-form-urlencoded`, `multipart/form-data`, `text/plain`
- GraphQL: add suspicious fields to input objects; overfetch response to detect changes
- Batch/bulk: arrays of objects; verify per-item allowlists not skipped

## Key Vulnerabilities

### Privilege Escalation

- Set role/isAdmin/permissions during signup/profile update
- Toggle admin/staff flags where exposed

### Ownership Takeover

- Change ownerId/accountId/tenantId to seize resources
- Move objects across users/tenants

### Feature Gate Bypass

- Enable premium/beta/feature flags via flags/features fields
- Raise limits/seatCount/quotas

### Billing and Entitlements

- Modify plan/price/prorate/trialEnd or creditBalance
- Bypass server recomputation

### Nested and Relation Writes

- Writable nested serializers or ORM relations allow creating or linking related objects beyond caller's scope

## Advanced Techniques

### GraphQL Specific

- Field-level authz missing on input types: attempt forbidden fields in mutation inputs
- Combine with aliasing/batching to compare effects
- Use fragments to overfetch changed fields immediately after mutation

### ORM Framework Edges

- **Rails**: strong parameters misconfig or deep nesting via `accepts_nested_attributes_for`
- **Laravel**: $fillable/$guarded misuses; `guarded=[]` opens all; casts mutating hidden fields
- **Django REST Framework**: writable nested serializer, read_only/extra_kwargs gaps, partial updates
- **Mongoose/Prisma**: schema paths not filtered; `select:false` doesn't prevent writes; upsert defaults

### Parser and Validator Gaps

- Validators run post-bind and do not cover extra fields
- Unknown fields silently dropped in response but persisted underneath
- Inconsistent allowlists between mobile/web/gateway; alt encodings bypass validation pipeline

## Bypass Techniques

### Content-Type Switching

- Switch JSON ↔ form-encoded ↔ multipart ↔ text/plain; some code paths only validate one

### Key Path Variants

- Dot/bracket/object re-shaping to reach nested fields through different binders

### Batch Paths

- Per-item checks skipped in bulk operations
- Insert a single malicious object within a large batch

### Race and Reorder

- Race two updates: first sets forbidden field, second normalizes
- Final state may retain forbidden change

## Testing Methodology

1. **Identify endpoints** - Create/update endpoints and GraphQL mutations
2. **Capture responses** - Observe returned fields to build candidate list
3. **Build sensitive-field dictionary** - Per resource: role, isAdmin, ownerId, status, plan, limits, flags
4. **Inject candidates** - Alongside legitimate updates across transports and encodings
5. **Compare state** - Before/after diffs across roles
6. **Test variations** - Nested objects, arrays, alternative shapes, duplicate keys, batch operations

## False Positives

- Server recomputes derived fields (plan/price/role) ignoring client input
- Fields marked read-only and enforced consistently across encodings
- Only UI-side changes with no persisted effect

## Pro Tips

1. Build a sensitive-field dictionary per resource and fuzz systematically
2. Always try alternate shapes and encodings; many validators are shape/CT-specific
3. For GraphQL, diff the resource immediately after mutation; effects are often visible even if the mutation returns filtered fields
4. Inspect SDKs/mobile apps for hidden field names and nested write examples
5. Prefer minimal PoCs that prove durable state changes; avoid UI-only effects

## Probe → signal

Harvest candidate fields first: the JSON the API *returns* for the object (GET),
admin/staff UI requests, JS bundles, OpenAPI/GraphQL schemas, and
`reconnaissance/parameter_discovery`.

| Probe | Vulnerable signal |
|---|---|
| Add `role`, `is_admin`, `admin`, `isStaff`, `permissions`, `scopes`, `group_id` to profile update / signup | re-read shows the privileged value; privileged endpoints now succeed |
| Add `email_verified`, `verified`, `status: "active"`, `approved` | verification/approval skipped |
| Add ownership: `user_id`, `owner_id`, `account_id`, `org_id`, `tenant_id`, `team_id` on create/update | object created in / moved to another tenant |
| Add billing: `plan`, `tier`, `credits`, `balance`, `price`, `discount`, `trial_ends_at`, `seats` | paid feature/credit without payment |
| Nested objects: `{"profile":{"role":"admin"}}`, `user[role]=admin`, Rails `*_attributes`, Django nested serializers | nested binding bypasses top-level allowlist |
| Type variants: `"role":["admin"]`, `"is_admin":"true"`, `1` | loose binding |
| Same field on different endpoints (signup vs update vs admin vs import) | one endpoint lacks the allowlist |

Always re-read the object with a separate request; a 200 on the write proves
nothing — some frameworks silently drop unknown fields.

Unknown field names: `arjun -u https://t/api/me -m JSON --headers "Authorization: Bearer <A>"`
on the update endpoint finds body keys the server reacts to; a validation error
naming a field (`"role is not a valid choice"`) proves the field is bound.

## Real-world patterns

`search_disclosed_reports(query="mass assignment <field>")`, also `query="parameter tampering price"`:

- New Relic #267781 — API access enabled for free via mass assignment.
- Uber #99424 — mass assignment on partners.uber.com.
- Shipt #388564, Adobe #218748 — price manipulation through parameter tampering.

## Proof standard (Baz)

- Baseline object (GET), the write with the extra field, the re-read showing the field changed, and one request that only works because of it (admin endpoint now 200).

## Triage reality

- Rejected: fields that change nothing meaningful (cosmetic flags), self-only effects with no privilege gained.
- Paid: role/permission escalation, cross-tenant ownership change, billing/entitlement changes, verification bypass.

## Tells from disclosed reports
- **Import and restore paths accept foreign keys:** `issue_ids` in project.json pulled in other projects' private issues ($20k). Service templates created via import became admin-only templates ($11k).
- **Extra create parameters:** `use_custom_template` plus `group_with_project_templates_id` copied private projects ($12k).
- **State fields:** `admin_approval`, `effective_status` (Reddit), role on membership resources (Helium org takeover), `verified`, `plan`.
- **Identity fields in profile updates:** `email` changed without verification (Reddit $5k, Stripe $3k).
- **Array or nested value on an identity field.** `{"email_address":["victim","attacker"]}` or `user[email][]=victim&user[email][]=attacker` made the reset mail go to both and leaked the token (Upserve #322985, UPchieve #1175081, GitLab #2293343 $35k). Try arrays, duplicate params, and `a@x.com,b@y.com` on any email/phone/user_id parameter of reset, invite, and verify flows.
- **Query string beats the body.** `newpassword` in the URL overrode the POST value in a reset form (Snapchat #96636 $1.5k); also test body vs query vs cookie precedence for ids (`steamid` cookie swap, CS Money #1179232).
- **Param value used as a method or scope.** `state=delete_all` passed to `public_send` wiped every issue (GitLab #186194); the `path:"."` share parameter shared a root folder (Nextcloud #889795); `undefined` parameter fetched another record (Starbucks #473742).
- **Create-body fields set status, visibility, ownership.** `{"state":"Open","public":true,"createdBy":"<other id>"}` on a Meteor insert skipped review (Legal Robot #260632); `issue_type=test_case` on the generic issues POST (GitLab #1113289); project `visibility` premium value (Lovable #3370430); Nintendo competition "Official" flag (#1653676); `taxClassification=TaxExempt` and price in a purchase body (Vimeo #49561, CS Money `/api/build/save` premium background #989415); billing purchase params targeting another account's email (Chaturbate #394329 $8k).
- **Autosave and draft mutations accept staff-only fields.** `AutosavePentestOpportunity package_name` (H1 #2431495), `UpdateInvitationPreferencesMutation` min bounty (H1 #981036); send the full input type from introspection to every autosave/draft/update mutation.
- **Edit endpoints that the UI limits to create/delete.** `PATCH` on API keys edited `roleIds`, `createdAt`, description (Frontegg #2149124); `PUT /settings/personal/authtokens` rewrote a token's own scope (Nextcloud #1193321); PUT on a reshare id changed download permission (#1724016); `PUT permissions=15` on a received read-only share (#619484).
- **Role enum in an invite or member body accepts internal values.** `/admins` or `/invite` with a role string not shown in the UI created a super-admin type (LINE BCRM #836081); `PUT team_member_ids` removed the last admin (H1 #141629); membership role for your own membership in another org (Helium #809816).
- **Second unrelated settings request marks email verified.** An extra `email` field in an ads-settings update set a verified address that then accepted invites (Reddit #1551176 $5k); locked email field accepted by the API (Yelp #3766455); partner email change reflected unconfirmed into Collaborator requests (Shopify #791775, #796808).
- **Client-side flags and JWT claims trusted.** Feature-flag claim such as `sip-outbound-call` in a client JWT granted an entitlement (8x8 #3837634); client-supplied `roles` in `/api/v1/me` unlocked the admin permissions page (Rocket.Chat #917946); response-flag flipping only works if the server rechecks (Omise #3356149).
- **Identity fields bound by Meteor/DDP methods.** `ufsImportURL` with another `userId` (Rocket.Chat #501084), user-presence status method (#501077), `e2e.updateGroupKey` (#1757663). Open devtools, list methods from the bundle, call each with a foreign id.
- **Parent/ownership fields on modify.** XML-RPC modify methods reassigned entities to other parents (Revive #3677576); tax override accepted a collection id of another shop (Shopify #93004 $2k); attachment `ParentId` change in Salesforce Apex (DoD #2950536); Basecamp import resolved attacker `gid` cross-tenant (#3543475).
- **Import paths bind what the UI never exposes.** BulkImports `httpUrlToRepo` with `file://` read local repos (GitLab #1685822 $22.3k); GitHub import `target_namespace` created a child group under an existing namespace (#301137 $750); project export serializes members' tokens (#158330). Craft the archive/JSON yourself.
- **Role and identity via unconfirmed email domains.** SCIM provisioning created verified users of any domain (GitLab #565883); email-prefix perks (`admin_@glovoapp.com` free delivery, #1296584); sign-up with an invited employee email (Shopify #2885269). Treat any logic keyed on email domain/prefix as bindable.
- **WordPress/BuddyPress plugin AJAX.** `wp_ajax_nopriv_` handlers that pass request arrays into `WP_Query`/post meta (`currentquery[...]` #157412, SCF #3893632) expose drafts and write meta; core REST single-item routes bypass plugin list filters (bbPress #3801107).
