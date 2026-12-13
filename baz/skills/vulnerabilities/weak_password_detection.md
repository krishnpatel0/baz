---
name: weak-password-detection
description: Weak password detection, credential stuffing, and brute-force testing using common passwords, system-generated credentials, and HTTP fuzzing / NSE brute-force tooling
---

# Weak Password Detection / Credential Brute-Force

Weak or default credentials remain one of the most prevalent and high-impact vulnerabilities. This skill covers systematic detection of weak passwords through dictionary attacks, credential stuffing, system-generated password prediction, and brute-force tooling.

## Attack Surface

- Login portals (web, API, mobile, SSH, FTP, Telnet, RDP)
- Admin panels, dashboards, and management interfaces
- Default or hardcoded credentials in applications and devices
- Self-registration flows with weak password policies
- Password reset flows that generate predictable tokens or passwords
- API key and token authentication with weak secrets

## Reconnaissance

### Identify Authentication Endpoints

- Standard login forms: `/login`, `/signin`, `/auth`, `/authenticate`, `/api/login`
- Admin panels: `/admin`, `/administrator`, `/manage`, `/console`, `/cpanel`
- API auth: `/api/v1/token`, `/oauth/token`, `/api/auth`, `/graphql` (login mutations)
- Service ports: SSH (22), FTP (21), Telnet (23), SMB (445), RDP (3389), MySQL (3306), PostgreSQL (5432), Redis (6379), MongoDB (27017)
- Mobile app login endpoints and deep-link auth handlers

### Determine Authentication Mechanism

- Form-based (POST with username/password fields)
- Basic Authentication (Base64 `Authorization: Basic ...`)
- Bearer token / JWT (password grant flow)
- API key in header, query parameter, or body
- Multi-step authentication (username first, then password)
- CAPTCHA presence and type (reCAPTCHA, hCaptcha, image-based, math)
- Rate limiting indicators (429 responses, lockout messages, delays)

### Enumerate Valid Usernames

- Error message differentiation: "Invalid username" vs "Invalid password"
- Registration page username availability checks
- Password reset flow: response timing or message leakage
- Public profiles, API responses, or metadata exposing usernames
- Common patterns: `admin`, `administrator`, `root`, `user`, `test`, `guest`, `support`, `service`, `api`, `dev`, `ops`
- Email format derivation from company domain patterns

## Key Vulnerabilities

### Weak Password Policies

- Insufficient minimum length for the authentication mode; NIST SP 800-63B-4 requires 15 characters for single-factor passwords and permits a minimum of eight when the password is only used as part of MFA
- Allowing common passwords: `password`, `123456`, `qwerty`, `admin`, `letmein`
- Not checking against breached password databases (Have I Been Pwned)
- Case-insensitive password storage
- Forced periodic changes without compromise evidence, which encourage predictable password changes
- Excessively short maximum length (indicates plaintext or weak hashing)

NIST SP 800-63B-4 recommends allowing a maximum of at least 64 characters and requires screening against common/compromised passwords and checking the entire password without truncation. Missing character-class rules is not a weakness: the standard prohibits mandatory composition rules and periodic resets without evidence of compromise. Apply these requirements when that standard is the target's policy baseline ([NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b.html#passwordver)).

### Default and Hardcoded Credentials

- Vendor defaults: `admin/admin`, `admin/password`, `root/root`, `guest/guest`
- Application frameworks: `django/admin`, `tomcat/tomcat`, `weblogic/weblogic`
- IoT devices, routers, cameras: manufacturer-specific defaults
- Database defaults: `postgres/postgres`, `sa/sa`, `root/(empty)`
- Cloud defaults: AWS instance metadata, Azure default service principals
- Hardcoded in source code, configuration files, or documentation

### Credential Stuffing

- Users reuse passwords across services
- Breached credential lists (COMB, Collection #1-5, etc.) enable mass account takeover
- No multi-factor authentication allows direct access with valid credentials
- Missing breach detection or forced password rotation after known leaks

### Predictable System-Generated Passwords

- Sequential or pattern-based: `Password1`, `Welcome2025!`, `CompanyName123`
- Time-based generation: passwords derived from registration timestamp
- Weak randomness: predictable PRNG seeds in password generators
- Reset tokens that double as temporary passwords with short expiration

### Brute-Force Vulnerabilities

- No rate limiting on login attempts
- Absent or ineffective account lockout (client-side only, easily bypassed)
- IP-based blocking without session/user correlation (rotate IPs via proxy)
- CAPTCHA bypassable or only triggered after excessive attempts
- Parallel login attempts not tracked (race conditions on attempt counters)
- Verbose error messages revealing valid usernames

## Advanced Techniques

### Targeted Password Lists

- Generate custom wordlists from:
  - Company name, product names, and domain components
  - Geographic location, industry terms
  - Season + year patterns: `Summer2025!`, `Winter2026@`
  - Keyboard walks and leet speak variations
  - Previously breached passwords for the target domain
- Scrape the target site to build a content-derived wordlist (e.g. a small custom Python crawler that harvests unique words)

### Credential Stuffing (describe, do not run)

- Credential stuffing is a real risk to report when login has no throttling, no bot defence and no breached-password screening — prove those properties on your own account; never run breach lists against real users

### Multi-Step Authentication Bypass

- Username enumeration → password brute-force on second step
- Session fixation between steps: manipulate step identifiers
- Skip steps via direct URL access to later stages
- Response manipulation to bypass verification checks

### API and Mobile-Specific

- GraphQL login mutations: batch brute-force via array inputs
- Mobile APIs often lack rate limiting compared to web frontends
- JWT password grant flows: brute-force against `/token` endpoint
- OAuth2 password grant: test `grant_type=password` with weak credentials

### Service-Level Brute-Force

- HTTP login endpoints: `ffuf` or custom scripts (see Tooling)
- SSH/FTP/SMB/Telnet and other services: `nmap` NSE `*-brute` scripts, e.g. `nmap -p 22 --script ssh-brute --script-args userdb=users.txt,passdb=passwords.txt target.com`
- Databases (MySQL, PostgreSQL, MongoDB, Redis): weak/default credentials via the matching NSE brute script (`mysql-brute`, `pgsql-brute`, `mongodb-brute`, `redis-brute`) or a custom client script
- Any protocol lacking a ready script: custom Python

## Tooling

### ffuf (primary for web logins)

- Login brute-force with multiple users and passwords:
  `ffuf -w users.txt:USER -w passwords.txt:PASS -u https://target.com/login -X POST -d "username=USER&password=PASS" -fr "Invalid"`
- JSON body / custom headers via `-H` and a JSON `-d` payload
- Filter by response size, status code, or regex to identify successes

### nmap NSE (service brute-force)

- `*-brute` scripts cover many non-HTTP services:
  `nmap -p 22 --script ssh-brute --script-args userdb=users.txt,passdb=passwords.txt target.com`
- Available scripts include `ssh-brute`, `ftp-brute`, `smb-brute`, `telnet-brute`, `mysql-brute`, `pgsql-brute`, `mongodb-brute`, `redis-brute`, `http-brute`, `http-form-brute`.

### Custom Python Scripts

- Use `requests` for the bounded run; parse CSRF tokens between requests
- Keep it slow and bounded; do not rotate IPs or proxies to evade limits on a bug-bounty target — showing that the limit is keyed on a spoofable header (`X-Forwarded-For`) is the finding, not using it at scale

### Wordlists (already in the sandbox)

- `/opt/wordlists/passwords/default-credentials/` — vendor defaults (SecLists `Default-Credentials`)
- `/opt/wordlists/passwords/top1000.txt`, `top10k.txt` — common passwords
- `/opt/wordlists/passwords/jwt-secrets.txt` — signing secrets for offline cracking
- `/opt/wordlists/usernames/` — common usernames
- `cewler` (installed) builds a target-specific word list from the site's own content

### Rules on bug-bounty targets

- Default credentials: a short vendor-specific list (≤ 10 pairs) on an admin panel, device or service you fingerprinted is fine. Stop at the first success, log in once, read nothing, log out.
- Real users: never guess passwords for accounts you do not own, never spray, never use breach or combo lists (credential stuffing harms real people and is out of scope everywhere).
- Rate-limit proof: your own account, N wrong attempts then the right one (see Proof standard).

## False Positives

- Honey accounts or honeypot responses designed to mislead attackers
- Temporary lockouts that resolve quickly (distinguish from permanent bans)
- Different error messages that don't actually indicate valid username enumeration
- CAPTCHA or WAF blocking that appears as a failed login
- Rate limiting that returns 429 instead of 401 (adjust timing)

## Pro Tips

1. Always start with default credentials and vendor-specific lists before broad brute-force
2. Enumerate usernames first; password brute-force without valid users is inefficient
3. Use small, targeted wordlists before massive lists like rockyou.txt
4. Monitor for rate limiting and adapt delays; aggressive brute-force causes IP bans and alerts
5. Test for password spraying (one password, many users) before targeted brute-force
6. Check for concurrent session limits; successful logins may kick out legitimate users
7. GraphQL batching can test multiple credentials in a single request, bypassing per-request limits
8. Document the password policy and recommend minimum standards (length appropriate to single-factor/MFA use, breach checking, and resistance to online guessing)
9. For web logins prefer `ffuf`; for other services use `nmap` NSE `*-brute` scripts or custom scripts with equivalent logic
10. Combine with MFA testing: weak passwords plus missing MFA is a critical finding

## Real-world patterns

`search_disclosed_reports(query="rate limit <endpoint>")`, `query="brute force otp"`:

- Bumble #743545 — brute-forcing the password-recovery code.
- HackerOne #127844 — credential brute force on an authentication endpoint; #170310 — rate-limit bypass on `/users/password`.
- CoinMate #3265780 — adding a phone number by brute-forcing the OTP.
- DoD #2748003 — missing rate limit on a password-reset page leading to PII disclosure.

## Proof standard (Baz)

- A **bounded** run against your own account: N wrong attempts then the right one, showing no lockout/throttle, plus the rate achieved. Never a full brute force, never against real users.
- For OTP/recovery codes: code space, rate, and expected time to exhaust — computed, not executed.
- Default credentials: the one successful login, the role it gave, then log out. Never try found or default credentials on other services or environments.

## Triage reality

- "No rate limit on login" alone is often informative; paid when it reaches an outcome (OTP/recovery-code brute force feasible within the code's lifetime, credential stuffing against an endpoint without other controls).
- Weak password policy alone is commonly out of scope.

## Tells from disclosed reports
- **Defaults on exposed management hosts are the most-filed but least-paid pattern.** `admin/admin` (Trellix #2160178), `tomcat:tomcat` (JetBlue #1267174), Cisco TelePresence (DoD #684070, #684758), Django admin small brute (Snapchat $1k #128114), Tiny File Manager (MTN), Fabric-CA unlimited tries (#411364). Confirm with one login and report the role.
- **Credentials sitting in the client.** Hardcoded Basic auth to a CRM proxy in a mobile app (Starbucks TR #232650), hardcoded API secrets in an Android APK (Reddit #1241116), autofilled creds in a dev panel (Acronis $250), a public log file with credentials (H1 CTF #890196). Pull strings from the APK/JS before guessing.
- **A success signal makes brute-force testable without logging in.** The presence of a cookie (Mars #3174778), a length change on the response (Omise #1465277), or a 200 vs 302 page (H1 #17512) tells valid from invalid. Look for the signal on your own account first.
- **Password policy findings are usually closed.** Missing complexity, short or no maximum length, no history check, and `password == old password` accepted (AWS #3514122) came back informative or "none"; one that did pay was reset flows that logged the user in when new equals old (Legal Robot #180895).
- **Reset flows that hand over a password or a login.** A temp password in the forgot-password response (DoD #2194928), a reset link that logs in before a new password is set (Phabricator $300 #809, Legal Robot #164648), and a reset with only a username (DoD #566811) are stronger than password strength.
- **Enumeration feeds guessing.** Forgot-password and resend-verification message differences (Smule #441161, #209008, Nextcloud #681468) are low alone; pair with a missing limit only if you can show the outcome.
