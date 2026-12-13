---
name: import_export_features
description: Import, export, migrate and "bring your data" features — the highest-paying surface in the disclosed reports — attacked for foreign-object references, SSRF through remote URLs, archive symlinks and traversal, command and object injection in validators, and exports that leak hidden or removed data
---

# Import / Export Features

The largest payouts in the report library cluster on one feature family:
**importers and exporters**. Project imports that accepted foreign object IDs
(two $20k IDORs), archive validators that shelled out (a $33k RCE), importers
that followed remote attachment URLs (a $10k SSRF), extracted symlinks (a $29k
file read) or deserialised API responses into objects (a $33k RCE), and
exporters that included data the UI hid ($10k–12.5k). Importers parse complex,
attacker-authored structures with the server's privileges; exporters collect
everything and forget the access rules.

## Attack surface

| Feature | Formats |
|---|---|
| Project/workspace/board import, "import from GitHub/Jira/Trello/CSV" | JSON/YAML manifests inside tar/zip, API responses from a remote service you control |
| Bulk upload (users, products, contacts) | CSV, XLSX, XML |
| Restore from backup, template import, theme/plugin upload | archives with code or config |
| Migration and sync connectors | remote URLs, OAuth to a service you control |
| Export ("Download as zip/CSV/PDF", GDPR export, report export) | everything the object references |

## Detection — probe and signal

| Probe (import) | Vulnerable signal |
|---|---|
| Export a legitimate object, then edit the manifest: change `*_id`, `author_id`, `project_id`, nested `attributes` that carry ids, to another tenant's objects | imported object now contains or links the foreign object |
| Add a field the UI never sets (`remote_attachment_url`, `avatar_url`, `import_url`, `source`) pointing at your OOB host / internal address | server fetches it (SSRF) |
| Archive with a symlink to `/etc/passwd`, an app config, or `../` paths | the linked file appears in the imported object or overwrites a file |
| Archive names or fields with shell metacharacters; huge archives | validator or extractor runs a shell command (`$(id)` evidence via OOB), or size checks are bypassed |
| Import from a remote service you control (fake GitHub/Jira API) returning unexpected types or keys | server-side deserialisation or method injection |
| Formulas and markup in imported CSV/XLSX that are later exported | formula/HTML injection into other users' exports |
| XML-based formats (XLSX, DOCX, SVG, XML imports) | XXE (see `xxe`) |

| Probe (export) | Vulnerable signal |
|---|---|
| Export an object that has hidden, deleted, private or partially disclosed parts | the export contains them |
| Export as a lower-privileged member | fields or attachments beyond that role |
| Compare the JSON export with the UI | internal tokens, secrets, emails, ids of other tenants |

## Proof standard

- Import attacks: two accounts in two tenants; show tenant B's private object
  appearing in tenant A's import, or the OOB/command evidence — on objects you
  created.
- Export attacks: the exported file next to the UI showing the same data hidden.
- Keep archives minimal and point symlinks at non-sensitive proof files first
  (`/etc/hostname`), then state what else is reachable.

## Anti-patterns

- Importing huge files to test limits (that is DoS — see `application_dos`).
- Reading real secrets beyond what proves the class.
- Reporting "CSV injection" in an export nobody opens in a spreadsheet.

## Tells from disclosed reports
- This feature family produced the highest web payouts in the library: GitLab import RCE ($33.5k), file read via bulk-import symlinks ($29k), import file read via a JSON schema `$ref` with open-uri ($16k), private objects via `issue_ids` ($20k), SSRF via `remote_attachment_url` ($10k), local repo import with `file://` ($22k).
- **Exports leak too:** "Export as .zip" included internal attachments and activity (HackerOne $12.5k, $10k). Template copy leaked private data.
- **Moves and copies** between projects re-resolve references (the UploadsRewriter traversal, $20k).
- **Imported data is often rendered** (markdown, notes), so XSS and redaction bugs surface there too.
- **Hidden fields in exports.** A CSV export carried internal descriptions (H1 #2011431); report exports included drafts (H1 #1664920); old revisions of wiki and task pages kept restricted text (Phabricator #203658). Diff the export against what your role sees in the UI.
- **CSV formula injection pays nothing alone.** An injected credentials-export CSV was closed as none (H1 #1131887); show a real victim-side effect or skip it.
- **Imported or exported text hides activity.** A null byte in a comment hid the timeline and audit entry (H1 #133322); report the render surface, not just the stored value.
