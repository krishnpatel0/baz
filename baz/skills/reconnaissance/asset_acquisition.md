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

Package id from the scope (`com.example.app`, or `id=` in a Play link).

```bash
mkdir -p /workspace/apps && cd /workspace/apps
apkeep -a com.example.app -d apk-pure -o acknowledge_dangers=true .   # mirror, no account
apkeep -a com.example.app -d f-droid .                                # open-source apps
# Google Play itself needs the user's Google account token: only if configured,
# apkeep -a com.example.app -e "$GOOGLE_EMAIL" -t "$GOOGLE_AAS_TOKEN" --accept-tos .
```

APKPure often returns an `.xapk` (split APKs): `unzip -q app.xapk -d app`;
`app/<package>.apk` is the base APK with the code, `config.*.apk` are
resources and native libraries.

**A mirror copy is evidence only after its signature matches the company's.**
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
