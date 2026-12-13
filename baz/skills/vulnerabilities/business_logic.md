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
- **Arithmetic the server trusts.** A line item with `quantity: -1` subtracted from the total (Upserve OLO, critical). Zeroing or deleting an auxiliary amount (`cancellation_amount`, `delivery_fee`, `tip`, `discount`) changed what was charged (Zomato). Try negative, zero, fractional (`0.001`), huge (`1e9`) and string (`"1e-9"`) values on every amount, quantity and duration.
- **Two-step payments with a gap between them.** Zomato created a wallet top-up order for ₹10,000, then the completion step accepted a smaller paid amount ($2k). Change the amount, currency or order id *between* create and confirm, and replay the confirm against a different order.
- **Pick the plan id yourself.** Gold memberships were activated by swapping in a cheaper or regional plan id, or a free trial id, at checkout. Enumerate plan, SKU and price ids from the app's config and JS, and buy the expensive one with the cheap one's id.
- **Hidden filter flags in requests.** `live=0` in a seller search returned suspended and inactive products (TikTok Shop). Look for `status`, `live`, `deleted`, `draft`, `include_hidden`, `archived` booleans in JS calls, and flip them.
- **Drop the verification field.** hover.com completed signup with a valid session when the OTP `code` field was omitted entirely. Remove (not blank) `code`, `otp`, `captcha`, `password` (2FA disable without re-auth on Localize) and `current_password` fields.
- **Lists that hand out the secret.** WordPress.com's invites list returned each pending invite's `invite_key` and link, so an inviter could accept as anyone. Check list, admin and export responses for tokens, keys and links meant for someone else.
- **Client config you can override.** Grammarly merged unvalidated query parameters into the app's config (`api.redirect`, `account.subscription`), giving XSS. Search the JS for config objects built from `location.search` or `URLSearchParams`.
- **Codes with a response-size oracle.** Uber promo/invite codes had three response lengths (valid, expired, invalid) and no rate limit ($5k). Compare lengths, not status codes, when brute-forcing short codes.
- **Ledgers that credit on a failed call.** Coinbase credited ETH when a nested contract call reverted or used `delegatecall`. For crypto deposits, send through a contract that reverts internally and check the balance.
- **Signed PSP strings with no delimiters.** Valve's signature was a hash over `name1value1name2value2` with no separators, so `Amount=2000` became `Amount2=000` and an email like `x&amount=100&ab=c@x` injected a new signed `amount` ($7.5k, #1295844). When an app signs or forwards fields to a provider, put `&`, `=` and digits in free-text fields and compare the signed string. Also seen: a hidden `LMI_PAYMENT_AMOUNT=0.01` form field (ok.ru WebMoney, #78436) and a PayPal `webscr` GET that carried the amount (#682344).
- **Invalid payment reference fails open.** `paymentProfileUuid` plus three random characters, or a made-up payment method id like `xyz`, gave free Uber rides (#574638 $1.5k, #162199); deleting the payment profile mid-trip also left the trip free (#216373). Send garbage, deleted and other users' payment ids and watch whether the order completes.
- **Swap the order between create and capture.** Create a cheap PayPal order, then submit its `order_id` to capture for the expensive purchase (Reddit coins, #1213765 $500). A reusable `payment_method_token` linked someone else's card (Upserve, #637267), and a forged "payment succeeded" callback topped up a card (Starbucks, #682617).
- **Amount outside the authenticated blob.** Shopify POS encrypted card data but left the amount unsigned, so amount tampering and replay worked (#56800); the PoS final-payment request let `amount_in`/`amount_out` be edited to overcharge or refund (#1089978).
- **Zero, negative and fractional quantities.** `quantity: 0` was accepted as one item at $0 (Reverb #357929); `0.1` was priced at 1/10 but delivered at 0.6 (Zomato #403783); negative tips and donations (`-0.99`, #927661), negative file sizes dodging storage quota (LINE #1068301 $500), negative buy/sell fees (Enter #74147 $250), and negative rating values (Udemy #73808, inDrive `rating:55`). Also try `first:-100` in GraphQL, which refilled a rate-limit bucket (Shopify #481518).
- **Rounding that dodges fees.** Micro-payments rounded the 20% platform fee to zero (H1 #808975); a minimum-amount trade executed 1:1 regardless of price (Stellar #330105); fixed-rate price lists allowed EUR-vs-USD arbitrage (PortSwigger #1677155).
- **Variant and plan strings are client-trusted.** A WooCommerce variation value `3-seats-3` changed to `10-seats-10` gave 10 tickets at the 3-seat price (#422331); free EDU/OSS plan ids found in a public issue tracker were applied at checkout (GitLab #882848); a premium trial reused with price 0 (LinkedIn #2131224).
- **Leading or trailing whitespace and `%00` slip past gated checks.** `" subscription/x"` passed the paid check and was trimmed afterwards (Imgur #1029027); `jp  @hey.com` with extra spaces bypassed premium username checks (Hey #963774); `%00` appended to an email gave a fresh per-email rate limit (#170310); `+tag` aliases defeat per-email throttles (#108645); a Turkish dotted `İ` beat a domain deny list (Frontegg #2033005).
- **Omitted freshness fields skip the check.** Dropping the `etag` made a stale-approval check pass (Nextcloud #3610332); an edit window enforced from a timestamp the client sent (CS Money #995969). Remove version, etag, timestamp and nonce fields one by one.
- **Race to defeat dedupe or limits.** Parallel claims differing only in an irrelevant `meta` parameter beat the "one free domain" dedupe (Automattic #2616045); delete one item, then fire parallel creates to pass a plan limit (Dust #3104355, SingleStore #3221185); one-time credit, loyalty, DC transfer and trial claims (Slack #165570, Vend #331940, Helium #974892, Weblate #1087188). Some programs now reject plan-limit races with no merchant impact (Shopify #413759), so tie the race to money or data.
- **Reset and cancel races.** Fire N parallel 2FA resets, cancel one, and the rest survive (H1 #2598548); a failed payment followed by a seat increase and cancel kept paid features (lemlist #1420697); plan changes made right after a profile change skipped review (X #2257374 $250).
- **UI-only restrictions.** Admin policies enforced in the web form fell to a direct API `PUT {"visibility":"internal"}` (GitLab #1086781 $1.4k); a premium setting changed via `/_api/update_user_setting {"setting":{"showAds":false}}` (pixiv #3183520 $3k); a confirm dialog skipped with `enableAuthorize=false` (MetaMask snap #3507241); plan-gated GraphQL mutations accepted with your own team id (H1 #460920 $500), and a plan switch left stale flags (#475660). Response flips (`false`->`true`) pay only when the server then serves the feature (Streamlabs #1070510).
- **Alternate channels skip the control.** Mobile `/oauth/token` skipped the web lockout (Instacart #160109); FTP upload skipped filename sanitisation (Vimeo #45368); a share type other than link skipped a forced-password policy (Nextcloud #1406926); a deeplink passed the sentinel `(all)` to send everything (Monero GUI #3648638). Re-run each protected action through every other door.
- **Objects live before approval.** An app pending review was usable by direct URL (Coinbase #5933 $1k); reporting a draft object leaked it via notification (LinkedIn #1675674); exports and old revisions kept restricted or deleted content (H1 #1664920, Phabricator #203658).
- **Quote from one context applied to another.** Set pickup in a non-surge area, then change the location at confirm (Uber #125250); WhatsApp opt-in with another customer's order id received their updates (Zomato #1523584); rating or ending any trip by `tripUUID` (Uber #724522 $1.5k).
- **Reuse of coupons and codes.** A leaked public coupon was reusable without limit (AWS merch #3426839); saved/abandoned carts kept an old sale price forever (Shopify #336131); a per-day once-per-restaurant perk reused (Zomato #486629); COD orders in "processing" awarded points before payment (WooCommerce Points #592803).
- **Verification tokens in the wrong response.** Tokens appeared in `/api/v1/user/breaches` (Mozilla #2712583), user bootstrap JSON (Legal Robot #163467), and an email-change resend URL (Shopify #229619). Old confirm and reset links survived resend, email change or a second change (WakaTime #263672, H1 #8082, IRCCloud #51166); changing email and back made both log in (#245305).
- **Verification flags survive edits.** Profile update accepted `email` and kept `verified` (Mavenlink #302731); name-change APIs accepted an email field (Acronis #906790); KYC name/DOB editable after approval (Exness #1446107); an unregistered victim email set on your account persisted into their later signup (DoD #3324823); email change without the current password then reset gives ATO (Uber #126377).
- **Weak constants and guessable codes.** OTP `0000` accepted for a phone change (inDrive #2588329 $2k); a short 6-char class join code (Khan #266090); a password-protected content cookie equal to `md5(password)` allowed offline guessing (Polldaddy #905816).
- **Counters and lists you can inflate.** Duplicate entries counted twice in a reserve proof (Monero #3699522); GraphQL aliases or batching beat a creation limit (H1 #2166697 $500); a batch with one cancelled child left the partner stuck (Bykea #3295503).
- **Triage reality additions.** Informative or none: reclaiming old program handles (#2241266), CRLF/`%0d%0a` content spoofing on error pages, unconfirmed marketing unsubscribe (#281472), captcha token reuse, SPF/header-only reports. Paid versions show durable money, entitlement or privacy impact.
