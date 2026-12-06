---
name: asset-acquisition
description: Get the in-scope thing that is not a website into the sandbox before testing it — Android APKs (Play, F-Droid, APKPure with a signature check against the company's assetlinks.json), verified smart contract source and proxy implementations without an API key, Chrome/Edge/Firefox extensions, VS Code extensions, npm and PyPI packages, desktop installers
---

# Asset acquisition

A mobile app, contract, extension or package in scope is tested from its own
code. Fetch it first, into `/workspace/apps/<id>/`, prove it is the real one,
then hand it to the skill for that kind. Download only what the program lists
(or what its listing links to). Never install or run what you download outside
the analysis tools: unpack and read it, or run it only where its skill says.

## Android (`android_apps`)

Package id from the scope (`com.example.app`, or `id=` in a Play link). Sources,
in this order, and **only these** authentic ones:

1. **Google Play**, the official store: always first. Signed in as the research
   Gmail; apkeep needs that account's Play token (`aas_et/...`):
   - Configured (the usual case): `GOOGLE_PLAY_EMAIL` and `GOOGLE_PLAY_AAS_TOKEN`
     are set in the sandbox.
     ```bash
     mkdir -p /workspace/apps && cd /workspace/apps
     apkeep -a com.example.app -d google-play -e "$GOOGLE_PLAY_EMAIL" \
       -t "$GOOGLE_PLAY_AAS_TOKEN" --accept-tos .
     ```
   - Otherwise saved by an earlier scan?
     `test_accounts(action="list", site="play.google.com")` (one account shared
     by every program and target); its `password` field holds the token, used
     the same way with `-t '<token>'`.
   - Not saved: Google's sign-in is a person's step (password and Google's
     automated-browser checks), so it goes into your one batched hand-off
     (`account_setup`, section 3): ask the user to open
     `https://accounts.google.com/EmbeddedSetup`, sign in as the research
     Gmail, accept, and paste the value of the `oauth_token` cookie (it works
     once, within minutes). Then exchange it yourself and save the token for
     every later scan:
     ```bash
     apkeep -a com.example.app -d google-play -e <research gmail> --oauth-token '<oauth_token>' --accept-tos .
     # prints "AAS Token: aas_et/..." and downloads the app
     ```
     `test_accounts(save, site="play.google.com", email_address=<research gmail>,
     password=<the aas_et token>, role="google-play", notes="Play token for apkeep")`.
   Never print the token in a note, report or message. apkeep printing only
   "Downloading ..." and writing no file means Google Play does not offer the
   app to that account (region or device): say so and go on to 2.
2. **The vendor itself**: the program's own build (a download link, a test
   build, a file in `/workspace/program/`), or an APK the company publishes on
   its own domains (a "Download APK" link on its site or help center, often for
   regions without Google Play). Find it from the company's pages and the
   program policy, never through search results that lead to other sites.
3. **F-Droid**, for open-source apps: built from the app's public source and
   signed by F-Droid (or by the developer, for reproducible builds).
   ```bash
   apkeep -a com.example.app -d f-droid .
   ```
4. **APKPure**, the one mirror allowed, and only as a last resort: its copy
   counts only after the certificate check below matches.
   ```bash
   apkeep -a com.example.app -d apk-pure -o acknowledge_dangers=true .
   ```

**Never scrape other APK sites** (apkmirror, apkcombo, apkmonk, apkdone,
uptodown, archives, GitHub uploads by strangers): their copies may be
modified, they sit behind bot protection, and searching them burns the whole
turn budget. When 1–4 all fail, stop: write a note
(`create_note(title="app not obtainable: <package>", category="plan")`) saying
which sources failed and why, record coverage `not_applicable` with that
reason, and finish. Test the app's backend through the web targets meanwhile.

Note in every finding where the APK came from (Google Play, vendor, F-Droid,
APKPure), its version, its SHA-256 and the certificate check.

Downloads can arrive as an `.xapk` or as split APKs (`unzip -q app.xapk -d app`
for the first): `<package>.apk` / `base.apk` is the one with the code,
`config.*.apk` hold resources and native libraries.

**Any copy not from Google Play is checked against the company's signing
certificate** (a Google Play download is the official build already). A vendor
download must match it; an APKPure copy that does not match is discarded; an
F-Droid build may carry F-Droid's own signature, which is expected: say so.
Read the signer, then compare it with the fingerprints the company publishes for
that package in `/.well-known/assetlinks.json` on its domains (main site, app
link and wallet domains, the deep-link hosts from the manifest):

```bash
apksigner verify --print-certs app/com.example.app.apk | grep 'SHA-256'
# (if apksigner is missing: sudo apt-get install -y apksigner)
curl -s https://example.com/.well-known/assetlinks.json   # sha256_cert_fingerprints
```

Same digest (colons and case aside) = genuine; say so in the notes. No
assetlinks file anywhere: compare with a second source (F-Droid, the program's
own download) or mark the copy unverified in every finding. A different digest:
discard it.

iOS apps are not tested by Baz: their IPA needs an Apple ID and a jailbroken
device. Their backend is tested through the web targets.

## Smart contracts (`smart_contract_audit`)

Verified source needs no API key: Blockscout (one host per chain: `eth.`,
`base.`, `optimism.`, `arbitrum.`, `polygon.`, `gnosis.blockscout.com`, ...)
says whether a contract is verified and which implementation sits behind a
proxy; Sourcify (by chain id: 1 Ethereum, 8453 Base, 10 Optimism, 42161
Arbitrum, 137 Polygon, 56 BNB) gives every source file with the exact compiler
settings. `slither "sourcify-<chain id>:<address>"` fetches and analyses a
verified contract in one step. Rebuilding it as a Foundry project needs care
(absolute source paths, import remappings, the original compiler and
optimizer): use the recipe in `web3/smart_contract_audit`, which also covers
proxies and unverified contracts (`heimdall`).

Solana programs: `web3/solana_programs` (the deployed binary with
`solana program dump`, source from the program's verified build or its repo).

## Browser extensions (`browser_extensions`)

```bash
ID=<32-letter id from the store URL>
curl -sSL -o ext.crx "https://clients2.google.com/service/update2/crx?response=redirect&prodversion=131.0&acceptformat=crx2,crx3&x=id%3D$ID%26uc"
curl -sSL -o ext.crx "https://edge.microsoft.com/extensionwebstorebase/v1/crx?response=redirect&x=id%3D$ID%26installsource%3Dondemand%26uc"   # Edge store id
# Firefox: the slug from addons.mozilla.org/.../addon/<slug>/
curl -s "https://addons.mozilla.org/api/v5/addons/addon/<slug>/" | python3 -c "import json,sys;print(json.load(sys.stdin)['current_version']['file']['url'])"
unzip -q ext.crx -d ext    # a .crx unzips directly (unzip skips its header); .xpi is a plain zip
```

`ext/manifest.json` first (permissions, host permissions, content scripts,
`externally_connectable`, web-accessible resources), then the scripts with
`js-beautify`.

## Packages and desktop apps (`desktop_applications`, `reverse_engineering`)

```bash
npm pack <package>                                # npm CLI or SDK -> .tgz of exactly what users install
pip download --no-deps --no-binary :all: -d py <package>   # PyPI source distribution
curl -sSL -m 600 -o ext.vsix.gz "https://marketplace.visualstudio.com/_apis/public/gallery/publishers/<publisher>/vsextensions/<name>/latest/vspackage"
gunzip -c ext.vsix.gz > ext.vsix && unzip -q ext.vsix -d vsix   # the gallery serves it gzipped
```

Desktop clients: the vendor's own download page or release feed (GitHub
releases, the update URL the app checks). Electron apps: `7z x` the installer,
then `npx asar extract resources/app.asar app/` and read it as a web app.
Installers and binaries are unpacked and read (`7z`, `binwalk`, `radare2`,
`strings`), never executed in the sandbox.

## Hand-off

Record what you fetched and how you verified it in a note per asset
(`create_note(title="acquired: <id>", category="general", tags=["acquired", "<kind>"])`
with the path, version, source and signature result), then finish, or start the
kind's skill when your task includes testing it.
