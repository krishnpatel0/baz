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
- **Per-permission gaps inside a team.** A member with only "Report" permission banned an Admin (H1 #816143); a read-only member could request, approve and disclose reports, and the first fix missed a second path ($500 each, #109483, #118718); a Bitwarden admin edited their own membership to owner (#272570); an invited co-owner removed the original owner (Paragon #274541); the last admin was removable via group PUT (H1 #141629). Enumerate every endpoint a low role can reach, not just the obvious one.
- **Plan gates on invites.** A free plan created an invite link carrying a Pro-only role (Lovable #3591764); pending invitations did not count against the seat limit (Dust #3102890); duplicate invites raced (Omise #1285538).
- **Invite token handling.** Email-forwarding let one invite token be used by many accounts (H1 #331691 $500); an invite link did not expire after use, quit or ban (H1 #209140); one token accepted by two accounts in a race (H1 #119354); a signup link carried editable JSON `d={"email":...}` (Mattermost #1357013); invites auto-accepted without consent (H1 #49566); players added to a group without consent (Rockstar #1029594).
- **Leave-program tricks.** The leave-program survey accepted another `team_handle`, giving new invites without leaving (H1 #999789); leave plus a forwarding security alias auto-invited the leaver ($2.5k, #334205).
- **Requirements skipped via a side door.** A program's 2FA requirement was not checked via collaborator invite (H1 #2571981), on bounty claim, or in the embedded submission form (#2528919); a temp-banned user submitted via the embedded form (#1133536); banned users could be added as collaborators (#1131306).
- **Removed members keep access.** A kicked crew member kept posting on old session perms (Rockstar #197153 $500); a removed user kept a view via an embedded form (H1 #463828 $500); left team still received notifications (#63729 $500); a shared-channel integration persisted after unshare (Slack #291822 $750); an Ad Manager restricted to promoted tweets could post organic ones (X #31082).
- **Domain and identity checks.** Dotted `İ` bypassed an invite domain deny list (Frontegg #2033005); an OAuth IdP with an arbitrary unverified email passed email verification (GitLab #617896); an admin added a user without acceptance (Slack #1663361); inviter-chosen display names enabled impersonation in invite emails (WakaTime #257119, Vimeo #56182, low).
- **Foreign ids inside team objects.** Attachments with `context_type=PentestOpportunity` and a foreign id uploaded into another team's object (H1 #2450215); referencing a private file in a public object widened its permissions (Phabricator #763177 $500); profile picture upload to any profile id (Vimeo #43617).
