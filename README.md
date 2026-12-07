`my-grc-policy-engine` is a fail-closed, Policy-as-Code compliance engine that evaluates infrastructure and repository telemetry against ISO/IEC 27001:2022 Annex A controls (A.5.3, A.8.9, A.8.24, A.8.28) mapped to SOC 2 Trust Services Criteria (CC6.1, CC7.1 / CC7.2, CC8.1) using Open Policy Agent (OPA) and Rego. It enforces time-bound exceptions (exceptions/exceptions.json), blocks non-compliant pull requests and scheduled runs in GitHub Actions, and generates auditable Markdown and JSON evidence artifacts tagged with timestamps and policy commit SHAs. This directly proves hands-on GRC engineering capability—translating regulatory controls into automated policy gates, evidence-as-code pipelines, and audit-ready reporting rather than manual checklist reviews.


## Architecture

![Architecture](/assets/images/27001-architecture.jpg "Architecture")

## Control Mapping Matrix

| ISO 27001 Control & Name | SOC 2 Control & Name | Telemetry Collector | Rego Policy File | Automated Finding Rules | Severity |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **A.5.3** Segregation of Duties *Pull requests need to be approved by somebody other than the author of the code.* | **CC8.1** Change Management *Document, assess, and approve all changes through structured requests. In code repositories, these are satisfied by pull requests.* | `github_collector.py` | `policies/iso27001_a8_28.rego` | `a8_28.review_not_required` | High |
| **A.8.9** Configuration Management | **CC8.1** Change Management **CC7.1/CC7.2** System Operations & Monitoring | `aws_collector.py` | `policies/iso27001_a8_9.rego` | `a8_9.baseline_missing`<br>`a8_9.baseline_unapproved`<br>`a8_9.baseline_review_stale`<br>`a8_9.config_not_monitored`<br>`a8_9.drift_detected`<br>`a8_9.unauthorized_change` | High / Med |
| **A.8.24** Use of Cryptography | **CC6.1** Logical and Physical Access Controls (Data Protection) | Terraform Plan `tfplan.json` | `policies/iac_s3_encryption.rego` | `iac_s3_encryption_missing` | High |
| **A.8.28** Secure Coding | **CC8.1** Change Management **CC6.1** Logical and Physical Access Controls **CC7.1** System Operations & Monitoring  | `github_collector.py` | `policies/iso27001_a8_28.rego` | `a8_28.standard_not_applied`<br>`a8_28.branch_unprotected`<br>`a8_28.sast_missing`<br>`a8_28.secret_scan_missing`<br>`a8_28.dependency_scan_missing`<br>`a8_28.secrets_in_repo`<br>`a8_28.critical_sast_open`<br>`a8_28.critical_cves_unfixed` | High / Med |

## Verification & Workflow Screenshots

**Blocked PR (Baseline Failure)**: `docs/screenshots/pr-blocked-baseline.png` — Pull request check failing closed when a resource violates policy (such as an unencrypted S3 bucket or missing baseline) with no active exception.

**Approved Exception (Timely Override)**: `docs/screenshots/pr-approved-exception.png` — Pull request check passing once a valid, non-expired entry is added to exceptions/exceptions.json (contrasted against an expired entry failing to bypass the gate).

**Green Nightly Run History**: `docs/screenshots/nightly-run-history.png` — GitHub Actions workflow run history showing scheduled/baseline runs passing and archiving audit_summary.md and JSON results as build artifacts.


## What I'd Do Differently in Production

**Expand telemetry collection to cloud and IdP**: Replace mocked/fixture payloads with read-only, least-privilege IAM/cloud collectors (e.g., AWS Config, CloudTrail, Security Hub) and identity provider (IdP) telemetry so access reviews, MFA/privileged role posture, and real drift are evaluated continuously from authoritative sources.

**Route findings to resource/control owners**: Push structured findings directly to Slack/Teams channels, Jira/ServiceNow tickets, or PagerDuty/security queues mapped by asset owner and control ID rather than relying solely on the GitHub Actions step summary and downloadable artifacts.

**Sign or hash evidence artifacts**: Generate SHA-256 digests for `github_results.json`, `aws_results.json`, and `audit_summary.md` — and sign bundles or attest provenance in CI (such as Sigstore/cosign or GitHub artifact attestations)—so auditors have cryptographic assurance that evidence was not altered after collection.