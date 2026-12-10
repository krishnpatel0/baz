---
name: business-logic
description: Business logic testing for workflow bypass, state manipulation, and domain invariant violations
---

# Business Logic Flaws

Business logic flaws exploit intended functionality to violate domain invariants: move money without paying, exceed limits, retain privileges, or bypass reviews. They require a model of the business, not just payloads.

## Attack Surface

- Financial logic: pricing, discounts, payments, refunds, credits, chargebacks
- Account lifecycle: signup, upgrade/downgrade, trial, suspension, deletion
- Authorization-by-logic: feature gates, role transitions, approval workflows
- Quotas/limits: rate/usage limits, inventory, entitlements, seat licensing
- Multi-tenant isolation: cross-organization data or action bleed
- Event-driven flows: jobs, webhooks, sagas, compensations, idempotency

## High-Value Targets

- Pricing/cart: price locks, quote to order, tax/shipping computation
- Discount engines: stacking, mutual exclusivity, scope (cart vs item), once-per-user enforcement
- Payments: auth/capture/void/refund sequences, partials, split tenders, chargebacks, idempotency keys
- Credits/gift cards/vouchers: issuance, redemption, reversal, expiry, transferability
- Subscriptions: proration, upgrade/downgrade, trial extension, seat counts, meter reporting
- Refunds/returns/RMAs: multi-item partials, restocking fees, return window edges
- Admin/staff operations: impersonation, manual adjustments, credit/refund issuance, account flags
- Quotas/limits: daily/monthly usage, inventory reservations, feature usage counters

## Reconnaissance

### Workflow Mapping

- Derive endpoints from the UI and proxy/network logs; map hidden/undocumented API calls, especially finalize/confirm endpoints
- Identify tokens/flags: stepToken, paymentIntentId, orderStatus, reviewState, approvalId; test reuse across users/sessions
- Document invariants: conservation of value (ledger balance), uniqueness (idempotency), monotonicity (non-decreasing counters), exclusivity (one active subscription)

### Input Surface

- Hidden fields and client-computed totals; server must recompute on trusted sources
- Alternate encodings and shapes: arrays instead of scalars, objects with unexpected keys, null/empty/0/negative, scientific notation
- Business selectors: currency, locale, timezone, tax region; vary to trigger rounding and ruleset changes

### State and Time Axes

- Replays: resubmit stale finalize/confirm requests
- Out-of-order: call finalize before verify; refund before capture; cancel after ship
- Time windows: end-of-day/month cutovers, daylight saving, grace periods, trial expiry edges

## Key Vulnerabilities

### State Machine Abuse

- Skip or reorder steps via direct API calls; verify server enforces preconditions on each transition
- Replay prior steps with altered parameters (e.g., swap price after approval but before capture)
- Split a single constrained action into many sub-actions under the threshold (limit slicing)

### Concurrency and Idempotency

- Parallelize identical operations to bypass atomic checks (create, apply, redeem, transfer)
- Abuse idempotency: key scoped to path but not principal → reuse other users' keys; or idempotency stored only in cache
- Message reprocessing: queue workers re-run tasks on retry without idempotent guards; cause duplicate fulfillment/refund

### Numeric and Currency

- Floating point vs decimal rounding; rounding/truncation favoring attacker at boundaries
- Cross-currency arbitrage: buy in currency A, refund in B at stale rates; tax rounding per-item vs per-order
- Negative amounts, zero-price, free shipping thresholds, minimum/maximum guardrails

### Quotas, Limits, and Inventory

- Off-by-one and time-bound resets (UTC vs local); pre-warm at T-1s and post-fire at T+1s
- Reservation/hold leaks: reserve multiple, complete one, release not enforced; backorder logic inconsistencies
- Distributed counters without strong consistency enabling double-consumption

### Refunds and Chargebacks

- Double-refund: refund via UI and support tool; refund partials summing above captured amount
- Refund after benefits consumed (downloaded digital goods, shipped items) due to missing post-consumption checks

### Feature Gates and Roles

- Feature flags enforced client-side or at edge but not in core services; toggle names guessed or fallback to default-enabled
- Role transitions leaving stale capabilities (retain premium after downgrade; retain admin endpoints after demotion)

## Advanced Techniques

### Event-Driven Sagas

- Saga/compensation gaps: trigger compensation without original success; or execute success twice without compensation
- Outbox/Inbox patterns missing idempotency → duplicate downstream side effects
- Cron/backfill jobs operating outside request-time authorization; mutate state broadly

### Microservices Boundaries

- Cross-service assumption mismatch: one service validates total, another trusts line items; alter between calls
- Header trust: internal services trusting X-Role or X-User-Id from untrusted edges
- Partial failure windows: two-phase actions where phase 1 commits without phase 2, leaving exploitable intermediate state

### Multi-Tenant Isolation

- Tenant-scoped counters and credits updated without tenant key in the where-clause; leak across orgs
- Admin aggregate views allowing actions that impact other tenants due to missing per-tenant enforcement

## Bypass Techniques

- Content-type switching (JSON/form/multipart) to hit different code paths
- Method alternation (GET performing state change; overrides via X-HTTP-Method-Override)
- Client recomputation: totals, taxes, discounts computed on client and accepted by server
- Cache/gateway differentials: stale decisions from CDN/APIM that are not identity-aware

## Special Contexts

### E-commerce

- Stack incompatible discounts via parallel apply; remove qualifying item after discount applied; retain free shipping after cart changes
- Modify shipping tier post-quote; abuse returns to keep product and refund

### Banking/Fintech

- Split transfers to bypass per-transaction threshold; schedule vs instant path inconsistencies
- Exploit grace periods on holds/authorizations to withdraw again before settlement

### SaaS/B2B

- Seat licensing: race seat assignment to exceed purchased seats; stale license checks in background tasks
- Usage metering: report late or duplicate usage to avoid billing or to over-consume

## Chaining Attacks

- Business logic + race: duplicate benefits before state updates
- Business logic + IDOR: operate on others' resources once a workflow leak reveals IDs
- Business logic + CSRF: force a victim to complete a sensitive step sequence

## Testing Methodology

1. **Enumerate state machine** - Per critical workflow (states, transitions, pre/post-conditions); note invariants
2. **Build Actor × Action × Resource matrix** - Unauth, basic user, premium, staff/admin; identify actions per role
3. **Test transitions** - Step skipping, repetition, reordering, late mutation
4. **Introduce variance** - Time, concurrency, channel (mobile/web/API/GraphQL), content-types
5. **Validate persistence boundaries** - All services, queues, and jobs re-enforce invariants


## False Positives

- Promotional behavior explicitly allowed by policy (documented free trials, goodwill credits)
- Visual-only inconsistencies with no durable or exploitable state change
- Admin-only operations with proper audit and approvals


## Pro Tips

1. Start from invariants and ledgers, not UI—prove conservation of value breaks
2. Test with time and concurrency; many bugs only appear under pressure
3. Recompute totals server-side; never accept client math—flag when you observe otherwise
4. Treat idempotency and retries as first-class: verify key scope and persistence
5. Probe background workers and webhooks separately; they often skip auth and rule checks
6. Validate role/feature gates at the service that mutates state, not only at the edge
7. Explore end-of-period edges (month-end, trial end, DST) for rounding and window issues
8. Use minimal, auditable PoCs that demonstrate durable state change and exact loss
9. Chain with authorization tests (IDOR/Function-level access) to magnify impact
10. When in doubt, map the state machine; gaps appear where transitions lack server-side guards

## Probe → signal

Map the flow first (browser tools + `list_requests`), write the invariants in
notes ("a coupon applies once", "price is set server-side", "step 3 requires
step 2"), then break each one.

| Invariant attacked | Probe | Vulnerable signal |
|---|---|---|
| Server owns the price | change `price`, `amount`, `total`, `currency`, `unit_price` in the cart/checkout request | order created at your price |
| Quantities are positive integers | `quantity=-1`, `0`, `0.01`, `1e-9`, `2147483648`, `NaN` | negative total, credit, free item, overflow |
| Currency/rounding consistent | switch currency mid-flow, tiny amounts that round to 0 | pay 0 / gain on conversion |
| One use per coupon/gift card/referral | replay, apply twice in one request (`codes=["X","X"]`), parallel apply (`race_conditions`) | discount stacked |
| Steps happen in order | call the final step (`/checkout/confirm`, `/verify/complete`) directly, skip payment/verification | completed without the required step |
| State transitions are guarded | cancel after shipping, refund twice, reopen closed items, edit after approval | illegal transition accepted |
| Limits enforced server-side | exceed trial/seat/storage/API limits by direct API calls or by downgrading after using premium | premium features without paying |
| Ownership survives changes | remove a member then reuse their invite/API key/session | access persists |
| Feature flags are server-side | call APIs behind disabled UI features | feature works |
| Only the provider marks an order paid | open the provider's return URL yourself (`/checkout/success?order=<id>&status=paid`, `/payment/callback?session_id=<other order's>`) without paying | order marked paid |
| Webhooks are authenticated | POST a provider-shaped event to the app's webhook (`/webhooks/stripe`, `/paypal/ipn`, `/api/payments/notify`) with your unpaid order id and no or a wrong signature | order marked paid — the app skipped `Stripe-Signature`/IPN verification |
| The paid amount matches the order | pay a cheap order, reuse its `payment_intent`/`session_id`/`token` to confirm an expensive one | expensive order fulfilled |
| Amount sent to the provider is server-built | HPP or delimiter injection in fields forwarded to the provider (`amount=1&amount=100`, `email=a@b.c&amount=1`, `;` or `&` inside a name field) | provider charges a different amount or currency than the order |
| Downgrade removes access | buy premium, create premium objects, downgrade/cancel, keep using them or create more by API | entitlement persists |

Find the provider first (checkout JS: `js.stripe.com`, `paypal.com/sdk`,
`checkout.razorpay.com`, `adyen`), then read its callback/webhook flow: the bug
is almost always the app trusting a value the provider was supposed to
confirm.

## Real-world patterns

`search_disclosed_reports(query="<feature> <abuse>", vuln_class="business_logic")`, e.g. `query="coupon"`, `query="negative quantity"`, `query="gift card"`:

- Stripe #1849626 — fee discounts redeemable many times → unlimited fee-free transactions ($5,000).
- Valve #1295844 — modifying in-flight data to a payment provider ($7,500).
- Semrush #771694 — negative quantities lowering marketplace prices.
- Reverb #759247 — race to redeem gift cards repeatedly.
- GitLab #894569 — running pipeline jobs as an arbitrary user ($12,000).
- HackerOne #999789 — receiving new invitations without leaving programs.

### From the disclosed-report library

Patterns the highest-paid public reports in this class share (query `search_disclosed_reports` for the full write-ups):

- **Data injected into downstream providers.** Values you control (even an email address) concatenated into parameters sent to a payment provider can change the amount or currency in flight.
- **Client-settable state.** Approval, review and status fields (`admin_approval`, `status`, `verified`) accepted from the client.
- **Single-use benefits.** Discounts, credits and offers accepted twice by racing the acceptance request.
- **Validation shortcuts.** Verification codes that accept a constant (`0000`) or an empty value; plan upgrade/downgrade sequences that skip review; quantity limits enforced only in the UI.
- **Feature interplay.** Two benign features combined (email forwarding + leave-program flow) expose private invitations; CI or automation features run jobs as another user.

## Proof standard (Baz)

- Before/after state from the product's own UI or API (balance, order total, plan, invoice) on accounts you own.
- For money: a real transaction only if the program allows test purchases; otherwise stop at the server's accepted quote/invoice and say so.
- Undo what you can (cancel orders, refund) and record it.
- Name the invariant broken, show intended vs abused flow side by side, and quantify: loss per action × how often it can be repeated.

## Triage reality

- Rejected: client-side-only effects (UI shows a discount the server recomputes), abuse that needs many real accounts or real payment fraud, "could" scenarios without the server accepting them.
- Paid: server-confirmed financial impact, entitlement bypass, workflow skips on security-relevant steps (verification, approval, payment).
## Tells from disclosed reports
- **One-time actions that aren't.** Stripe's accept-fee-discount endpoint was called 30 times and gave 30 discounts ($5k). Gift cards, coupons, "free premium", email-verify rewards and referral bonuses: replay sequentially, then in parallel.
- **State fields the client sends.** `admin_approval=APPROVED`, `effective_status=ACTIVE` skipped ad review and payment (Reddit, $5k). Edits after approval went live without re-review (inDriver Job). Resend writes with the state you want.
- **Payment flows.** A double payout via PayPal (Coinbase, $10k), modified in-flight data to the payment provider (Valve, $7.5k), "pay an arbitrary amount to top up a wallet", a third-party `wallet_id` accepted (Zomato). Follow money through redirects to the PSP and back, and tamper with amounts, currency, ids and the callback.
- **Client-side-only validation.** Links validated only in the browser, then shown in the *edit* view (Reddit scheduled posts). Check every render surface: edit, preview, email, export.
- **Privacy side effects.** Changing email on Android unset "Protect your Tweets" ($2.9k). After every account change, recheck privacy and security settings.
- **Invite and approval flows.** A limited user created referrals without permission. Edits bypassed approval. Leave-program plus invite tricks harvested private invites.
- **Search widgets and caches** returned protected content (private tweets via search-widget preview caches).
