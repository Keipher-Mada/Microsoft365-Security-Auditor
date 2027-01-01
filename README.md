# Microsoft 365 Security Auditor

I built this project at home to get more hands-on experience with Microsoft 365 security. Working in IT support, I deal with user accounts and permissions quite regularly. I wanted to take that a step further and learn how to spot security issues, rather than just manage the accounts.

## What I built

The auditor is a PowerShell script that checks for common security issues, assigns a severity to each finding and suggests how to address it. It generates an HTML dashboard and a CSV report.

I built it in two stages:

- **Offline mode:** I created a fictional company environment with 11 users, three Conditional Access policies, three enterprise applications and two emergency access records. This let me test security scenarios that I couldn't easily recreate with a free Entra licence.
- **Live mode:** I connected the script to my own Microsoft Entra ID Free tenant using Microsoft Graph to test whether it could identify issues using real directory data.

## Offline security assessment

![Offline audit dashboard](Docs/Screenshots/Offline-Dashboard.png)

I ended up with 14 security checks covering the following areas:

| Area | What I looked for |
|---|---|
| Identity and access | Missing MFA registration, inactive accounts, guest accounts, excessive privileges and disabled accounts retaining roles |
| Conditional Access | Unjustified MFA exclusions, legacy authentication and administrator MFA policies |
| Enterprise applications | Excessive permissions and unused applications |
| Emergency access | Missing sign-in alerts and overdue account testing |

Using the sample data and an audit date of 28 December 2026, the script reports 14 findings: **6 High, 6 Medium and 2 Review**.

Some of the more interesting findings were:

- **George (IAM-006):** A first-line support technician with Global Administrator permissions when Helpdesk Administrator would be more appropriate. A compromised account could have access far beyond what George needs for his job.
- **Ian (CA-101):** A finance user excluded from the general MFA policy without an approved reason. I would investigate why the exception exists and restore appropriate protection.
- **Mail Insights (APP-001):** An application with `Mail.ReadWrite` permissions when it only needs read access. I would review what the application actually needs before removing the unnecessary permission.

Not every unusual configuration is a vulnerability. For example, an emergency access account may legitimately be excluded from certain policies, but still needs monitoring and regular testing.

I've put the full findings and recommended fixes in my [security assessment report](Docs/Security-Assessment.pdf).

## Testing with a real Entra tenant

I didn't want the project to rely entirely on fictional JSON files, so I created a few test users in my own Entra tenant.

For one test, I assigned Frank the Helpdesk Administrator role and disabled his account without removing that role. Charlie was also disabled, but had no administrative role.

The script correctly identified Frank (IAM-005) without flagging Charlie for the same issue.

![Live audit finding](Docs/Screenshots/Live-Assessment.png)

Although Frank couldn't sign in while disabled, leaving unnecessary administrative permissions behind is poor offboarding practice. If the account were re-enabled later, it would still have those privileges.

The next step was to remove Frank's role, leave the account disabled and run the audit again to check that the finding was resolved.

![Remediation validation](Docs/Screenshots/Remediation-Validation.png)

## Running the script

You'll need PowerShell 7. Offline mode uses the sample data included in the repository and doesn't require a Microsoft licence or account.

```powershell
# Run from the repository root
.\Scripts\Invoke-SecurityAudit.ps1 -Mode Offline -AuditDate "2026-12-28"
```

For live mode, install the following Microsoft Graph modules:

```powershell
Install-Module Microsoft.Graph.Authentication -Scope CurrentUser
Install-Module Microsoft.Graph.Users -Scope CurrentUser
Install-Module Microsoft.Graph.Identity.Governance -Scope CurrentUser
```

Then run the script against an Entra tenant you're authorised to audit:

```powershell
$TenantId = "YOUR-TENANT-ID"
.\Scripts\Invoke-SecurityAudit.ps1 -Mode Live -TenantId $TenantId
```

Live mode uses the read-only Graph permissions `User.Read.All` and `RoleManagement.Read.Directory`, with appropriate consent. The script doesn't make changes to the tenant. Reports are saved in `Reports/` (or `Reports/Live/` for live mode); don't publish reports containing real tenant information.

## Use of AI

I used ChatGPT to help plan the lab, write and troubleshoot the PowerShell script, and put together the documentation. I set up the test environment, ran the audits and checked the results myself. My main aim was to understand the security issues, why they matter and how to address them, rather than write every line of code from scratch.

## What I learned and limitations

One of the more useful parts was working out what actually counts as a security finding. I also ran into a Graph permissions error when listing directory role assignments: being able to read users didn't automatically give me access to their roles.

A few things to keep in mind:

- I used Entra ID Free, so the live mode currently checks enabled guest accounts (IAM-003) and disabled accounts with direct directory role assignments (IAM-005). The remaining checks use fictional data.
- The tool doesn't assess indirect role assignments or prove that MFA and Conditional Access are effectively enforced.
- No findings doesn't necessarily mean an account is secure. Some checks need additional evidence or someone to review the business context.
- The severity levels and 90-day thresholds are my lab criteria, not an official Microsoft Secure Score or compliance assessment.

This is a home lab, not a production auditing tool. If I take it further, I'd like to test Conditional Access and application permissions in a licensed environment.
