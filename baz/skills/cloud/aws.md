---
name: aws
description: AWS cloud security testing covering IAM misconfigurations, S3 exposure, metadata abuse, and privilege escalation paths
---

# AWS Cloud Security

AWS misconfigurations frequently expose credentials, data, and lateral movement paths. This skill covers direct AWS API testing and post-compromise enumeration from EC2/Lambda/container workloads. For SSRF-mediated metadata access, combine with the ssrf skill.

## Attack Surface

**Identity**
- IAM users, roles, groups, policies (inline and managed)
- Access keys, session tokens, SSO/SAML federation
- Cross-account roles, trust policies, permission boundaries

**Storage & Data**
- S3 buckets, objects, bucket policies, ACLs, Block Public Access settings
- EBS snapshots, RDS snapshots, AMIs shared publicly
- Secrets Manager, SSM Parameter Store, KMS keys

**Compute**
- EC2 instances, Lambda functions, ECS/EKS tasks
- Instance metadata service (IMDSv1/v2) at `169.254.169.254`
- User data, launch templates, AMIs

**Network**
- Security groups, NACLs, VPC endpoints, public subnets
- ELB/ALB/CloudFront misconfigurations

**Management**
- CloudTrail, Config, GuardDuty gaps
- Cognito user pools, API Gateway, AppSync

## Reconnaissance

**Credential Discovery**
- Environment variables: `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`
- `~/.aws/credentials`, `~/.aws/config`, CI/CD env vars, `.env` files
- Hardcoded keys in source, mobile apps, JavaScript bundles

**Unauthenticated Enumeration**

The `aws` CLI is not in the sandbox. Anonymous bucket checks need only `curl`
(below); install the CLI (`pipx install awscli`) only when the program allows
using credentials you found, and then only `aws sts get-caller-identity`
(`exploitation/post_exploitation`).

```bash
B=target-bucket
curl -sI https://$B.s3.amazonaws.com/ | head -1                 # 404 NoSuchBucket / 403 exists / 200 listable
curl -s "https://$B.s3.amazonaws.com/?list-type=2&max-keys=20"  # anonymous ListBucket: <Key> elements = public listing
curl -s https://$B.s3.amazonaws.com/?acl                          # readable ACL (rare, reportable)
curl -sX PUT --data-binary 'baz-write-test' https://$B.s3.amazonaws.com/baz-<token>.txt -o /dev/null -w '%{http_code}\n'
# 200 on PUT = anonymous write: delete it right away (curl -X DELETE same URL) and report
```

Use two separate checks — they answer different questions and must not be conflated:

**1. Bucket existence (does the name resolve?)**

Goal: learn whether a bucket name exists in AWS, without needing `s3:ListBucket`.
- `head-bucket` or `curl -I` HTTP status is the signal — not `aws s3 ls`.
- `403 Forbidden` → bucket exists but you lack access (private or wrong account).
- `404 Not Found` → bucket does not exist in that region, or name is wrong.

```
aws s3api head-bucket --bucket target-bucket --no-sign-request 2>&1
curl -I https://target-bucket.s3.amazonaws.com/
```

**2. Public listing (is ListBucket granted to anonymous users?)**

Goal: confirm `s3:ListBucket` is publicly granted — a separate and stronger finding than existence alone.
- Only run `aws s3 ls` for this step; a successful listing returns object keys/prefixes.
- Failure here does not disprove existence (a private bucket still returns 403 on list).

```
aws s3 ls s3://target-bucket --no-sign-request
```

**Authenticated Enumeration (with any credentials)**
```
aws sts get-caller-identity
aws iam get-account-authorization-details 2>/dev/null
aws iam list-users
aws iam list-roles
aws iam list-attached-user-policies --user-name <user>
aws s3 ls
aws ec2 describe-instances
```

## Key Vulnerabilities

### S3 Misconfigurations

- Public read/write buckets (ACL `public-read`, policy `"Principal":"*"`)
- AuthenticatedUsers group grants (`http://acs.amazonaws.com/groups/global/AuthenticatedUsers`)
- ListBucket enabled publicly → object key enumeration
- Sensitive object keys guessable: `backup/`, `db/`, `.env`, `config/`, `logs/`

**Test:**
```
aws s3 ls s3://BUCKET --no-sign-request
aws s3 cp s3://BUCKET/sensitive-file . --no-sign-request
curl https://BUCKET.s3.amazonaws.com/
```

### IAM Privilege Escalation

**Resource control policies:** AWS Organizations RCPs impose an organization-level limit on supported resources, including access by external principals. Map resource-account RCPs as well as principal-account SCPs, identity/resource policies, session policies, and permission boundaries when assessing a cross-account or leaked-key path. RCPs do not grant access and do not apply uniformly to every service; an identity-policy allow alone does not describe the effective permission ([AWS RCP documentation](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_rcps.html)).

Common escalation paths (verify with `aws iam simulate-principal-policy` when possible):

| Permission | Escalation |
|------------|------------|
| `iam:CreatePolicyVersion` | Attach admin policy version to self |
| `iam:SetDefaultPolicyVersion` | Roll back to older permissive policy version |
| `iam:PassRole` + `lambda:CreateFunction` | Create Lambda with admin role, invoke |
| `iam:PassRole` + `ec2:RunInstances` | Launch EC2 with instance profile |
| `sts:AssumeRole` on overprivileged role | Cross-account or same-account pivot |
| `iam:UpdateAssumeRolePolicy` | Add self to trust policy of privileged role |
| `iam:AttachUserPolicy` / `PutUserPolicy` | Self-grant admin |

**Test:**
```
aws iam list-attached-user-policies --user-name $(aws sts get-caller-identity --query Arn --output text | cut -d/ -f2)
aws iam simulate-principal-policy --policy-source-arn <arn> --action-names iam:CreateAccessKey --resource-arns "*"
```

### Instance Metadata Abuse

**IMDSv1 (no token required)**
```
curl http://169.254.169.254/latest/meta-data/iam/security-credentials/
curl http://169.254.169.254/latest/meta-data/iam/security-credentials/<role-name>
curl http://169.254.169.254/latest/user-data
```

**IMDSv2 bypass contexts**
- SSRF with header injection if server forwards `X-aws-ec2-metadata-token`
- Container sidecars without hop limit enforcement
- Misconfigured proxies allowing link-local access

### Snapshot and Backup Exposure

- Public EBS/RDS snapshots: `aws ec2 describe-snapshots --restorable-by-user-names all`
- AMIs with `Public` launch permission containing secrets or keys
- Backup vaults cross-account without proper isolation

### Lambda and Serverless

- Overprivileged execution roles (`AdministratorAccess` on Lambda role)
- Environment variables containing secrets (visible via `lambda:GetFunctionConfiguration`)
- Function URLs or API Gateway without auth
- Event source mappings triggering on attacker-controlled events

### Cognito Misconfigurations

- Self-signup enabled with elevated default group membership
- Missing app client secret on confidential flows
- Custom attribute write permissions allowing privilege fields (`custom:role`, `custom:admin`)
- ID token custom claims trusted by backend without verification

### KMS and Secrets

- KMS key policies allowing `Principal: *` or overly broad accounts
- Secrets Manager secrets readable by unintended roles
- SSM parameters under `/` with `GetParameter` for unauthenticated or low-priv callers

## Advanced Techniques

**Cross-Account Role Assumption**
- Find roles trusting `*` or external accounts broadly
- Confused deputy: service assumes role without external ID validation

**CloudFront Origin Exposure**
- Origin pointing directly to S3 website or ALB bypassing WAF
- Signed URL/cookie misconfiguration allowing object access

**Resource-Based Policy Gaps**
- S3 bucket policy allowing `s3:GetObject` from unintended principals
- Lambda resource policy `Principal: *` with weak condition keys

## Testing Methodology

1. **Discover credentials** — Keys in code, env, metadata, or SSRF
2. **Identify principal** — `get-caller-identity`, map effective permissions
3. **Enumerate resources** — S3, EC2, IAM, Lambda within policy bounds
4. **Escalation paths** — Run escalation checklist against attached policies
5. **Data exposure** — Public buckets, snapshots, secrets, user-data scripts
6. **Persistence** — New access keys, backdoor roles, Lambda triggers (only in authorized scope)


## False Positives

- Intentionally public static assets bucket with no sensitive keys
- Read-only `s3:ListBucket` on empty marketing bucket
- Metadata endpoint unreachable from tested context (no SSRF, IMDSv2 enforced with hop limit)
- Simulated escalation blocked by permission boundary or SCP
- 403 on S3 that indicates existence but not readable content (still note for recon, not data breach)

## Impact

- Mass data exfiltration from S3/RDS/snapshots
- Full account or organization compromise via IAM escalation
- Persistent backdoor access through new keys or roles
- Regulatory exposure (PII/PCI in unencrypted public buckets)

## Pro Tips

1. Always run `get-caller-identity` first to know your effective principal
2. Distinguish 403 vs 404 on S3 — both are useful, mean different things
3. Check instance profile role, not just user credentials, from metadata
4. Review trust policies on roles, not just permission policies
5. Combine with subdomain takeover — dangling S3 bucket names in DNS CNAMEs

## Tooling

Prefer credential-light, install-once CLIs. The sandbox has `awscli`/`python`/`pipx`/`go` and build-time egress.

- **awscli** — the primary enumeration tool (used throughout this skill). Always start with `aws sts get-caller-identity`.
- **enumerate-iam** (andresriancho) — tiny script that brute-forces which API calls a set of keys can make when you can't read your own policy:
  ```
  git clone https://github.com/andresriancho/enumerate-iam && cd enumerate-iam
  pip install -r requirements.txt
  python enumerate-iam.py --access-key AKIA... --secret-key ...
  ```
- **cloudsplaining** (Salesforce) — offline IAM policy risk analysis; finds privilege-escalation/resource-exposure in the auth-details JSON:
  ```
  pipx install cloudsplaining
  aws iam get-account-authorization-details > auth.json
  cloudsplaining scan --input-file auth.json
  ```
- **CloudFox** (BishopFox) — single Go binary for fast post-compromise inventory and "what can I do from here" surfacing: `cloudfox aws --profile <profile> all-checks`
- **Pacu** (Rhino Security Labs) — the standard AWS exploitation framework; heavier, but its `iam__privesc_scan` module automates the escalation table above. Use for a full exploitation session (`run iam__enum_permissions`, then `run iam__privesc_scan`).

## Tells from disclosed reports

- **GitHub Actions OIDC roles without a `sub` condition are assumable from any repo.** Role ARNs sit in public workflow YAML (`role-to-assume: arn:aws:iam::<id>:role/...`); from your own repo with `id-token: write` run `aws-actions/configure-aws-credentials` and `sts get-caller-identity`. Also check `repo:org/*` wildcards (need `StringLike`), a duplicated `StringEquals` key in Terraform (last one wins, silently dropping `sub`), and renamed/deleted org names that can be re-registered (Datadog Security Labs, 2024).
- **whoAMI: `ec2:DescribeImages` by name with `most_recent` and no `owners` picks an attacker's public AMI.** Publish a same-named newer AMI; the victim pipeline launches it. Grep IaC for `aws_ami` without `owners`/`--owners` (Datadog, 2025).
- **Predictable service-created buckets can be squatted ("Bucket Monopoly").** `cf-templates-<hash>-<region>`, Glue/EMR/SageMaker/CDK `cdk-*-assets-<acct>-<region>` names are global; pre-create in unused regions, then poison the template/script the service later reads. Look for scripts that "create bucket if not exists" without `--expected-bucket-owner` (Aqua, 2024).
- **Abandoned bucket names still referenced by software are takeover targets.** `curl -sI https://<bucket>.s3.amazonaws.com/` returning `NoSuchBucket` for a name hard-coded in installers, updaters, JS or CI means you can register it and receive updates/templates; prove with an access log or marker object, not by serving payloads (watchTowr, 2025).
- **Default service roles carry `AmazonS3FullAccess`.** SageMaker `AmazonSageMaker-ExecutionRole-*`, `AWSGlueServiceRole`, `AmazonEMRStudio_RuntimeRole_*` and Ray's role can overwrite `aws-glue-assets-*`, `cf-templates-*`, `cdk-*` buckets, turning S3 write into code execution as a deploying role (Aqua "Shadow Roles", 2025).
- **Unanchored allowlist regex in CI webhooks.** CodeBuild `ACTOR_ID` filters written as `1234|5678` without `^$` match any longer numeric GitHub ID; sequentially assigned IDs let an attacker mint a matching account, run a PR build and read the PAT from build process memory (Wiz "CodeBreach", 2026).
- **Confused deputy via parameter casing.** AppSync `CreateDataSource` rejected cross-account `serviceRoleArn` but accepted the same key in different JSON case, so a role trusting `appsync.amazonaws.com` in any account could be driven by the attacker. Try case/encoding variants of ARN-bearing parameters in services that take a role (Datadog, 2022). For SaaS integrations, test whether the vendor requires a per-tenant `ExternalId` and whether you can register another customer's role ARN.
- **ECS on EC2: a low-privilege task can read other tasks' credentials.** Instance-role creds from IMDS plus impersonating the ECS agent over the ACS channel return every co-located task's role; check `169.254.169.254` reachability from tasks and task co-tenancy (Sweet Security "ECScape", 2025).
- **Cognito identity pools: try the guest path first.** `aws cognito-identity get-id --identity-pool-id <region>:<uuid> --no-sign-request`, then `get-credentials-for-identity`; the role often has `s3:*`, `iot:*` wildcards (MQTT `#` subscribe leaked every board id, Bugcrowd Opera Pinboards, $800). Pool IDs are in front-end JS; self-signup into the user pool then `get-credentials-for-identity --logins cognito-idp.<r>.amazonaws.com/<pool>=<IdToken>` frequently yields a broader authenticated role (hackingthe.cloud, HITB 2023).
- **Less-known IAM escalators scanners miss.** `iam:SetDefaultPolicyVersion`, deleting/replacing permission boundaries, deleting a policy with an explicit Deny, `lambda:UpdateFunctionConfiguration` (malicious layer), `glue:UpdateDevEndpoint` (swap SSH key), `ecs:RegisterContainerInstance`+`StartTask`, `apprunner:UpdateService` (no PassRole), `bedrock-agentcore:*CodeInterpreter` with PassRole, CloudFormation StackSets. Put credential theft in EC2 user-data rather than SSH (hackingthe.cloud, Datadog pathfinding.cloud, 2025).
- **Account IDs without credentials.** `aws sts get-access-key-info --access-key-id AKIA...` returns the owning account; `s3:ResourceAccount` wildcard conditions brute an S3 bucket's owner digit by digit; a Principal ARN in your own bucket/trust policy is rejected if the user/role does not exist in the target account (Frichette, Tracebit, 2024).
- **Public resource playbook.** With an account ID: `ec2 describe-images/describe-snapshots --owner-ids`, `rds describe-db-snapshots --include-public`, `ssm list-documents --filters Key=Owner,Values=Public`, ECR pulls, open SNS/SQS/Lambda policies (hackingthe.cloud, 2024).
- **IMDS probe order.** `/iam/` 404 = no role, empty 200 = role removed; then `security-credentials/`, `dynamic/instance-identity/document`, `user-data`. ECS tasks use `169.254.170.2$AWS_CONTAINER_CREDENTIALS_RELATIVE_URI`; Lambda has env creds in `/proc/self/environ`, not IMDS (hackingthe.cloud, 2023).
- **Exposed `.env` plus `iam:CreateRole`/`AttachRolePolicy` is the real attacker chain.** `/.env` fetch, `get-caller-identity`, create `AdministratorAccess` role, multi-region Lambda scanners, S3 list/get/delete extortion; report the escalation pair from `simulate-principal-policy` rather than executing it (Unit 42, 2024).
- **Terraform state is a credential store.** `terraform.tfstate`, `env:/*/terraform.tfstate` in open buckets, CDNs or repos holds plaintext keys; one read led GitHub app, Azure SP, Key Vault, then a second AWS account's admin key (Pen Test Partners, 2026).
- **Lambda read access leaks secrets everywhere.** `lambda list-functions --query Functions[].Environment` dumps env vars of every function (26.7% had secrets); `get-function` returns a pre-signed code URL (Orca, 2022).

## Real-world patterns

`search_disclosed_reports(query="s3 bucket <issue>")`, `query="cognito"`, `query="aws keys"`:

- Flickr #1342088 — account takeover through direct AWS Cognito API calls.
- Omise #508459 — SSRF in webhooks disclosing AWS private keys.
- Shopify #1021906 — public S3 bucket exposing other users' images ($2,900).
- HackerOne #1598347 — stored XSS through a deleted S3 bucket that an old widget still loaded.
- DoD #2083771 — RCE and IAM credential exfiltration.
- Basecamp #2107680 — AWS keys and cookies leaked via a memory-leak bug in librsvg ($8,868).

## Proof standard (Baz)

- Buckets: list a few object names / read one non-sensitive object; for write, upload a uniquely named marker file and delete it (only if the program allows writes).
- Keys: `aws sts get-caller-identity` and permission enumeration only (`reconnaissance/secret_validation`).
- Cognito: create/modify only your own identities; show the attribute that should not be writable.
- Metadata via SSRF: the role **name** only. IAM escalation paths are described from the permissions `get-caller-identity`/enumeration showed, not executed. Name the resource ARN and the policy statement at fault.

## Triage reality

- Public buckets with intentionally public assets: not a finding. Listing enabled with sensitive objects, writable buckets serving app content, Cognito attribute tampering, leaked working keys: high/critical.
