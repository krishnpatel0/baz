---
name: team_and_invitation_flows
description: Organisations, teams, invitations and roles — privilege escalation through membership and role APIs, invitations that skip email verification or leak tokens and emails, permissions that survive revocation, UI-only restrictions, and banned or removed users who keep access
---

# Team, Organisation and Invitation Flows

Multi-user products are full of state transitions — invite, accept, change
role, remove, ban, transfer ownership — and each one is an authorisation
decision developers test less than the main feature. ~220 disclosed reports
sit here: membership resources editable across organisations, permission
pages hidden in the UI but open in the API, invitations that let anyone with
a matching email join without verifying it, GraphQL invitation types that
return private emails, and revoked staff who keep acting through an installed app.

## Attack surface

| Flow | Check |
|---|---|
| Invite member (by email, by username, by link) | who can invite, which role can be granted, whether the invitee's email must be verified |
| Accept invitation | token entropy, reuse, binding to the invited email, acceptance by another account |
| Change role / permissions | can a member raise their own role, or edit another org's membership id |
| Remove / ban / revoke | do sessions, API tokens, app installs and OAuth grants die with the membership |
| Transfer ownership, leave organisation | last-admin removal, orphaned resources |
| Group / team management pages | reachable by roles that cannot see them in the navigation |
| Invitation objects in APIs | fields like `email`, `token`, `inviter` exposed to the wrong party |

## Detection — probe and signal

Build three accounts: owner (A), low-privilege member (B), outsider (C), and a second organisation owned by C.
Reuse saved ones first (`test_accounts action=list`); new ones come from the
research mailbox `+tag` aliases (`mailboxes`), and invitations are read with
`read_mail`. Record every invite id, membership id and token you see: they are
the inputs for the cross-organisation probes.

| Probe | Vulnerable signal |
|---|---|
| As B, replay the owner's role-change request on your own membership with `role=admin` | B becomes admin |
| As C, send membership/role requests with A's organisation's membership ids | cross-organisation change accepted |
| As B, open settings/admin pages and API routes hidden from B's navigation | they load and act |
| Invite an email you control but have not verified on a fresh account | join succeeds without proving the mailbox (impersonate a company domain) |
| Inspect invitation API/GraphQL responses for another user's invite | email, token or acceptance link of someone else |
| Accept an invitation token with a different account | accepted |
| Remove or downgrade B, then replay B's old requests, API token, and app-installed actions | still authorised |
| Ban/deactivate B, then try password reset, re-invite, collaboration features | still reachable |
| Client-side gates ("enable 2FA before inviting") — flip the response flag | the server performs the action |

## Proof standard

- Requests and responses from the low-privileged or outside account doing the
  privileged action, and the state change visible from the owner account.
- For revocation bugs: the timestamp of removal, then the later successful action.
- Use only organisations and accounts you created.

## Anti-patterns

- "Admin can do admin things" — check the documented role matrix first.
- Inviting real employees' emails or joining real customer organisations.
- Reporting UI elements hidden but harmless (no action behind them).

## Tells from disclosed reports
- **Role on the membership resource is writable:** an invited member PATCHed themselves to admin (Helium). An access-list owner escalated to top roles (Teleport $21k). A viewer created access keys (Mail.ru $15k).
- **Invites without email verification** (Shopify Partners 2025), SCIM provisioning onto existing users (HackerOne 2025), auto-accepting a collaborator when emails match (Shopify store takeover via a race, $15.25k).
- **Pending invites leak metadata to anonymous users** (private report titles).
- **Leaving or removal doesn't revoke** object access or API keys. Banned users' API tokens kept working.
- **Requirements enforced at invite time only** (location rules bypassed for private program invites).
