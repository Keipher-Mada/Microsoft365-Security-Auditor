
param(
    [datetime]$AuditDate = (Get-Date),

    [ValidateSet("Offline", "Live")]
    [string]$Mode = "Offline",

    [string]$TenantId
)

$ErrorActionPreference = "Stop"

# Locate project folders
$ProjectRoot = Split-Path $PSScriptRoot -Parent
$DataPath = Join-Path $ProjectRoot "SampleData\users.json"
$ReportPath = Join-Path $ProjectRoot "Reports"

# Reject malformed offline fixture records before producing reports.
function Read-LabJsonArray {
    param([string]$Path, [string[]]$RequiredProperties)
    $Records = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json -NoEnumerate
    if ($Records -isnot [array] -or $Records.Count -eq 0) {
        throw "Expected a non-empty JSON array in $Path."
    }
    foreach ($Record in $Records) {
        if ($null -eq $Record -or $Record -isnot [pscustomobject]) {
            throw "Invalid or empty record in $Path."
        }
        foreach ($Property in $RequiredProperties) {
            if (-not $Record.PSObject.Properties[$Property]) {
                throw "Missing required property '$Property' in $Path."
            }
        }
    }
    return ,$Records
}

# Load fictional user data
if ($Mode -eq "Offline") {

    $Users = Read-LabJsonArray -Path $DataPath -RequiredProperties @(
        "displayName", "userPrincipalName", "accountEnabled", "userType",
        "roles", "mfaRegistered", "lastSuccessfulSignIn"
    )
    foreach ($User in $Users) {
        if ([string]::IsNullOrWhiteSpace($User.userPrincipalName) -or
            [string]::IsNullOrWhiteSpace($User.displayName) -or
            $User.accountEnabled -isnot [bool] -or
            $User.roles -isnot [array] -or
            $User.userType -notin @("Member", "Guest") -or
            ($null -ne $User.mfaRegistered -and $User.mfaRegistered -isnot [bool])) {
            throw "Invalid user identity, role list or account status in sample data."
        }
    }
    if (@($Users.userPrincipalName | Sort-Object -Unique).Count -ne $Users.Count) {
        throw "Duplicate user principal names in sample data."
    }

    $ModeLabel = "Offline Demo"
    $ScopeNote = "14 rules evaluated with fictional data where evidence is available. Missing role approvals, authentication methods or activity evidence are not verified passes. Conditional Access checks use predefined policy assumptions."

}
else {

    $ModeLabel = "Live Microsoft Graph Assessment"
    $ScopeNote = "Limited live assessment: IAM-003 and IAM-005 only. Direct role assignments only; other controls are not assessed."
    $AuditDate = Get-Date

    $ReportPath = Join-Path $ReportPath "Live"
}

# Create a list to store security findings
$Findings = [System.Collections.Generic.List[object]]::new()

# Function to record security findings
function Add-Finding {
    param(
        $RuleID,
        $Severity,
        $User,
        $Issue,
        $Recommendation
    )

    $Findings.Add([PSCustomObject]@{
        RuleID         = $RuleID
        Severity       = $Severity
        AffectedAsset  = $User
        Issue          = $Issue
        Recommendation = $Recommendation
    })
}

if ($Mode -eq "Offline") {

# Audit each user
foreach ($User in $Users) {

    $IsAdmin = @($User.roles).Count -gt 0

    # IAM-001: Administrator without registered MFA
    if ($User.accountEnabled -and
        $IsAdmin -and
        $null -ne $User.mfaRegistered -and
        $User.mfaRegistered -eq $false) {

        Add-Finding `
            -RuleID "IAM-001" `
            -Severity "High" `
            -User $User.userPrincipalName `
            -Issue "Administrator without registered MFA" `
            -Recommendation "Review MFA registration and enforcement."
    }

    # IAM-002: Inactive account
    if ($User.accountEnabled -and
        $User.lastSuccessfulSignIn) {

        $LastSignIn = [datetime]$User.lastSuccessfulSignIn
        $InactiveDays = ($AuditDate - $LastSignIn).TotalDays

        if ($InactiveDays -gt 90) {

            Add-Finding `
                -RuleID "IAM-002" `
                -Severity "Medium" `
                -User $User.userPrincipalName `
                -Issue "Account inactive for over 90 days" `
                -Recommendation "Confirm whether this account is still required."
        }
    }

    # IAM-003: Guest account review
    if ($User.accountEnabled -and
        $User.userType -eq "Guest") {

        Add-Finding `
            -RuleID "IAM-003" `
            -Severity "Review" `
            -User $User.userPrincipalName `
            -Issue "Enabled guest account" `
            -Recommendation "Verify sponsorship and business justification."
    }

    # IAM-004: Unknown MFA registration status
    if ($User.accountEnabled -and
        $IsAdmin -and
        $null -eq $User.mfaRegistered) {

        Add-Finding `
            -RuleID "IAM-004" `
            -Severity "Review" `
            -User $User.userPrincipalName `
            -Issue "Administrator MFA registration status unknown" `
            -Recommendation "Obtain MFA registration evidence."
    }

    # IAM-005: Disabled privileged account
    if (-not $User.accountEnabled -and $IsAdmin) {

        Add-Finding `
            -RuleID "IAM-005" `
            -Severity "Medium" `
            -User $User.userPrincipalName `
            -Issue "Disabled account retains administrator roles" `
            -Recommendation "Review and remove unnecessary role assignments."
    }
}



# =========================================
# Advanced Identity Security Checks
# =========================================

foreach ($User in $Users) {

    $IsAdmin = @($User.roles).Count -gt 0

    # IAM-006: Excessive administrator privileges
    if ($User.accountEnabled -and
        $User.PSObject.Properties["approvedRoles"]) {

        $ExcessRoles = @($User.roles | Where-Object {
            $_ -notin $User.approvedRoles
        })

        if ($ExcessRoles.Count -gt 0) {

            Add-Finding `
                -RuleID "IAM-006" `
                -Severity "High" `
                -User $User.userPrincipalName `
                -Issue "Excessive administrator privileges: $($ExcessRoles -join ', ')" `
                -Recommendation "Review role assignments and apply least privilege."
        }
    }

    # IAM-007: Weak privileged authentication method
    if ($User.accountEnabled -and
        $IsAdmin -and
        $User.authenticationMethod -eq "SMS") {

        Add-Finding `
            -RuleID "IAM-007" `
            -Severity "Medium" `
            -User $User.userPrincipalName `
            -Issue "Privileged account relies on SMS authentication" `
            -Recommendation "Register phishing-resistant authentication and verify enforcement."
    }
}

# =========================================
# Conditional Access Security Checks upadte
# =========================================

$PolicyPath = Join-Path $ProjectRoot "SampleData\conditional-access.json"

$Policies = Read-LabJsonArray -Path $PolicyPath -RequiredProperties @(
    "policyId", "displayName", "state", "target", "excludedUsers", "grantControl"
)

# Verify expected demonstration policies exist
foreach ($PolicyID in @("CA-001", "CA-002", "CA-003")) {

    $Matches = @($Policies | Where-Object policyId -eq $PolicyID)

    if ($Matches.Count -ne 1) {
        throw "Expected exactly one policy with ID $PolicyID."
    }
}

foreach ($Policy in $Policies) {
    if ($Policy.state -notin @("enabled", "disabled", "enabledForReportingButNotEnforced") -or
        $Policy.excludedUsers -isnot [array]) {
        throw "Invalid state or exclusions for policy $($Policy.policyId)."
    }
    if ($Policy.policyId -eq "CA-001" -and
        ($Policy.target -ne "AllUsers" -or $Policy.grantControl -ne "MFA" -or
         $Policy.approvedEmergencyExclusions -isnot [array])) {
        throw "Unexpected CA-001 definition; review the simulated policy."
    }
    if ($Policy.policyId -eq "CA-002" -and
        ($Policy.target -ne "AllUsers" -or $Policy.grantControl -ne "Block" -or
         "ExchangeActiveSync" -notin $Policy.clientApps -or
         "OtherLegacyClients" -notin $Policy.clientApps)) {
        throw "Unexpected CA-002 definition; review the simulated policy."
    }
    if ($Policy.policyId -eq "CA-003" -and
        ($Policy.target -ne "Administrators" -or
         $Policy.grantControl -ne "PhishingResistantMFA")) {
        throw "Unexpected CA-003 definition; review the simulated policy."
    }

    # CA-101: MFA policy coverage
    if ($Policy.policyId -eq "CA-001") {

        if ($Policy.state -ne "enabled") {

            Add-Finding `
                -RuleID "CA-101" `
                -Severity "High" `
                -User "Tenant: CA-001" `
                -Issue "Organisation-wide MFA policy is not enforced" `
                -Recommendation "Review policy readiness and enable appropriate MFA enforcement."
        }
        else {

            foreach ($User in $Users) {

                if ($User.accountEnabled -and
                    $User.userPrincipalName -in $Policy.excludedUsers) {

                    $ApprovedException = (
                        $User.emergencyAccess -eq $true -and
                        $User.userPrincipalName -in $Policy.approvedEmergencyExclusions
                    )

                    if (-not $ApprovedException) {

                        Add-Finding `
                            -RuleID "CA-101" `
                            -Severity "High" `
                            -User $User.userPrincipalName `
                            -Issue "Unjustified exclusion from general MFA policy" `
                            -Recommendation "Review the exclusion and restore appropriate MFA coverage."
                    }
                }
            }
        }
    }

    # CA-102: Legacy authentication protection
    if ($Policy.policyId -eq "CA-002" -and
        $Policy.state -ne "enabled") {

        Add-Finding `
            -RuleID "CA-102" `
            -Severity "High" `
            -User "Tenant: CA-002" `
            -Issue "Legacy authentication blocking policy is not enforced" `
            -Recommendation "Review policy impact and safely enable legacy authentication blocking."
    }

    # CA-103: Privileged MFA enforcement
    if ($Policy.policyId -eq "CA-003" -and
        $Policy.state -ne "enabled") {

        Add-Finding `
            -RuleID "CA-103" `
            -Severity "Medium" `
            -User "Tenant: CA-003" `
            -Issue "Phishing-resistant administrator MFA policy is not enforced" `
            -Recommendation "Validate administrator readiness and enforce phishing-resistant MFA."
    }
}


# =========================================
# Enterprise Application Security Checks
# =========================================

$AppPath = Join-Path $ProjectRoot "SampleData\applications.json"
$Applications = Read-LabJsonArray -Path $AppPath -RequiredProperties @(
    "displayName", "accountEnabled", "permissionType", "grantedPermissions",
    "approvedPermissions", "lastObservedActivity", "activityEvidenceAvailable"
)

$SensitivePermissions = @(
    "Mail.ReadWrite",
    "Mail.Send",
    "Files.ReadWrite.All",
    "Directory.ReadWrite.All",
    "RoleManagement.ReadWrite.Directory"
)

foreach ($App in $Applications) {
    if ([string]::IsNullOrWhiteSpace($App.displayName) -or
        $App.accountEnabled -isnot [bool] -or
        $App.grantedPermissions -isnot [array] -or
        $App.approvedPermissions -isnot [array] -or
        $App.activityEvidenceAvailable -isnot [bool] -or
        ($App.activityEvidenceAvailable -and -not $App.lastObservedActivity)) {
        throw "Invalid or incomplete application evidence."
    }

    # APP-001: Excessive application permissions
    if ($App.accountEnabled -and
        $App.permissionType -eq "Application") {

        $ExcessPermissions = @(
            $App.grantedPermissions | Where-Object {
                $_ -notin $App.approvedPermissions
            }
        )

        if ($ExcessPermissions.Count -gt 0) {

            $SensitiveExcess = @(
                $ExcessPermissions | Where-Object {
                    $_ -in $SensitivePermissions
                }
            )

            $Severity = "Medium"

            if ($SensitiveExcess.Count -gt 0) {
                $Severity = "High"
            }

            Add-Finding `
                -RuleID "APP-001" `
                -Severity $Severity `
                -User "Application: $($App.displayName)" `
                -Issue "Excessive application permissions: $($ExcessPermissions -join ', ')" `
                -Recommendation "Review and revoke unnecessary application permissions."
        }
    }

    # APP-002: Dormant application retaining access
    if ($App.accountEnabled -and
        $App.grantedPermissions.Count -gt 0 -and
        $App.activityEvidenceAvailable -eq $true -and
        $App.lastObservedActivity) {

        $LastActivity = [datetime]$App.lastObservedActivity
        $InactiveDays = ($AuditDate - $LastActivity).TotalDays

        if ($InactiveDays -gt 90) {

            Add-Finding `
                -RuleID "APP-002" `
                -Severity "Medium" `
                -User "Application: $($App.displayName)" `
                -Issue "Dormant application retains permissions" `
                -Recommendation "Confirm business requirements and remove unused application access."
        }
    }
}

# =========================================
# Emergency Access Security Checks
# =========================================

$EmergencyPath = Join-Path $ProjectRoot "SampleData\emergency-access.json"

$EmergencyAccounts = Read-LabJsonArray -Path $EmergencyPath -RequiredProperties @(
    "userPrincipalName", "signInAlertsConfigured", "lastAccessTest"
)
$ExpectedEmergencyAccounts = @($Users | Where-Object emergencyAccess -eq $true)
foreach ($User in $ExpectedEmergencyAccounts) {
    $Evidence = @($EmergencyAccounts | Where-Object userPrincipalName -eq $User.userPrincipalName)
    if ($Evidence.Count -ne 1) {
        throw "Expected one emergency access evidence record for $($User.userPrincipalName)."
    }
}

foreach ($Account in $EmergencyAccounts) {
    if ($Account.userPrincipalName -notin $ExpectedEmergencyAccounts.userPrincipalName -or
        $Account.signInAlertsConfigured -isnot [bool] -or
        -not $Account.lastAccessTest) {
        throw "Invalid or incomplete emergency access evidence."
    }

    # EAM-001: Emergency access monitoring
    if ($Account.signInAlertsConfigured -eq $false) {

        Add-Finding `
            -RuleID "EAM-001" `
            -Severity "High" `
            -User $Account.userPrincipalName `
            -Issue "Emergency access sign-in alerting not configured" `
            -Recommendation "Configure monitoring and alerts for emergency access account usage."
    }

    # EAM-002: Overdue emergency access validation
    $LastTest = [datetime]$Account.lastAccessTest
    $DaysSinceTest = ($AuditDate - $LastTest).TotalDays

    if ($DaysSinceTest -gt 90) {

        Add-Finding `
            -RuleID "EAM-002" `
            -Severity "Medium" `
            -User $Account.userPrincipalName `
            -Issue "Emergency access account validation overdue" `
            -Recommendation "Test emergency access functionality and document the results."
    }
}


}
else {

    # =========================================
    # Live Microsoft Graph Assessment
    # =========================================

    if (-not $TenantId) {
        throw "A Tenant ID is required for Live mode."
    }

    Connect-MgGraph `
        -TenantId $TenantId `
        -Scopes "User.Read.All","RoleManagement.Read.Directory" `
        -ContextScope Process | Out-Null

    try {

        $Context = Get-MgContext

        if ($Context.TenantId -ne $TenantId) {
            throw "Connected tenant does not match the requested tenant."
        }

        $Users = @(Get-MgUser -All -Property `
            Id,DisplayName,UserPrincipalName,AccountEnabled,UserType)

        $RoleAssignments = @(
            Get-MgRoleManagementDirectoryRoleAssignment -All
        )

        $RoleDefinitions = @(
            Get-MgRoleManagementDirectoryRoleDefinition -All
        )

        foreach ($User in $Users) {

            if (-not $User.UserPrincipalName -or
                $null -eq $User.AccountEnabled -or
                -not $User.UserType) {

                throw "Incomplete user data received from Microsoft Graph."
            }

            # IAM-003: Enabled guest account
            if ($User.AccountEnabled -eq $true -and
                $User.UserType -eq "Guest") {

                Add-Finding `
                    -RuleID "IAM-003" `
                    -Severity "Review" `
                    -User $User.UserPrincipalName `
                    -Issue "Enabled guest account" `
                    -Recommendation "Verify sponsorship and business justification."
            }

            # IAM-005: Disabled account retains roles
            if ($User.AccountEnabled -eq $false) {

                $AssignedRoles = @(
                    $RoleAssignments | Where-Object {
                        $_.PrincipalId -eq $User.Id
                    }
                )

                if ($AssignedRoles.Count -gt 0) {

                    $RoleNames = foreach ($Assignment in $AssignedRoles) {

                        $Definition = $RoleDefinitions | Where-Object {
                            $_.Id -eq $Assignment.RoleDefinitionId
                        }

                        if ($Definition) {
                            $Definition.DisplayName
                        }
                        else {
                            "Role ID: $($Assignment.RoleDefinitionId)"
                        }
                    }

                    Add-Finding `
                        -RuleID "IAM-005" `
                        -Severity "Medium" `
                        -User $User.UserPrincipalName `
                        -Issue "Disabled account retains directory roles: $($RoleNames -join ', ')" `
                        -Recommendation "Review and remove unnecessary role assignments."
                }
            }
        }

    }
    finally {

        Disconnect-MgGraph | Out-Null
    }
}


# Calculate audit statistics
$HighCount = @($Findings | Where-Object Severity -eq "High").Count
$MediumCount = @($Findings | Where-Object Severity -eq "Medium").Count
$ReviewCount = @($Findings | Where-Object Severity -eq "Review").Count

$AffectedUsers = @($Findings.AffectedAsset | Sort-Object -Unique)
$HealthyUsers = @($Users | Where-Object {
    $_.userPrincipalName -notin $AffectedUsers
})

# Display audit summary
Write-Host "`n========================================" -ForegroundColor Cyan
Write-Host "       Microsoft 365 Security Audit" -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan

Write-Host "Mode: $ModeLabel"
Write-Host "Assessment Scope: $ScopeNote"
Write-Host "Audit Date: $($AuditDate.ToString('yyyy-MM-dd'))"
Write-Host "Users Scanned: $($Users.Count)"
Write-Host "Total Findings: $($Findings.Count)"

Write-Host "`nSeverity Summary"
Write-Host "High:     $HighCount" -ForegroundColor Red
Write-Host "Medium:   $MediumCount" -ForegroundColor Yellow
Write-Host "Review:   $ReviewCount" -ForegroundColor Cyan
Write-Host "Users without findings: $($HealthyUsers.Count)" -ForegroundColor Green

# Display security findings
Write-Host "`nSecurity Findings" -ForegroundColor Yellow

$Findings | Format-Table RuleID, Severity, AffectedAsset, Issue -AutoSize

# Display users without findings
Write-Host "Users Without Findings" -ForegroundColor Green

$HealthyUsers | Format-Table displayName, userPrincipalName -AutoSize

# Ensure the Reports folder exists
New-Item -ItemType Directory -Path $ReportPath -Force | Out-Null

# Generate CSV security report
$CsvPath = Join-Path $ReportPath "SecurityFindings.csv"

if ($Findings.Count -gt 0) {
    $Findings | Export-Csv -Path $CsvPath -NoTypeInformation -Encoding UTF8
}
else {
    '"RuleID","Severity","AffectedAsset","Issue","Recommendation"' |
        Set-Content -Path $CsvPath -Encoding UTF8
}

Write-Host "`nCSV report saved:" -ForegroundColor Green
Write-Host $CsvPath


# Generate HTML security dashboard
$HtmlPath = Join-Path $ReportPath "SecurityAudit.html"

# Convert findings into an HTML table
if ($Findings.Count -gt 0) {
    $FindingsTable = ($Findings |
        Select-Object RuleID, Severity, AffectedAsset, Issue, Recommendation |
        ConvertTo-Html -Fragment) -join "`n"
}
else {
    $FindingsTable = "<p>No security findings identified.</p>"
}

# Convert users without findings into an HTML table
if ($HealthyUsers.Count -gt 0) {
    $HealthyTable = ($HealthyUsers |
        Select-Object displayName, userPrincipalName |
        ConvertTo-Html -Fragment) -join "`n"
}
else {
    $HealthyTable = "<p>All users have at least one finding.</p>"
}

# Calculate severity chart percentages
$Total = [Math]::Max(1, $Findings.Count)

$HighPercent = [Math]::Round(($HighCount / $Total) * 100)
$MediumPercent = [Math]::Round(($MediumCount / $Total) * 100)
$ReviewPercent = [Math]::Round(($ReviewCount / $Total) * 100)

if ($Mode -eq "Offline") {
    $AssetScope = "Users: $($Users.Count) | Policies: $($Policies.Count) | Applications: $($Applications.Count) | Emergency access accounts: $($EmergencyAccounts.Count)"
}
else {
    $AssetScope = "Users: $($Users.Count) | Conditional Access, applications and emergency access: not assessed"
}

# HTML dashboard
$Html = @"
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Microsoft 365 Security Auditor</title>

<style>

body {
    font-family: Arial, sans-serif;
    background: #f1f5f9;
    color: #1e293b;
    margin: 0;
    padding: 30px;
}

.container {
    max-width: 1400px;
    margin: auto;
}

.header {
    background: #14263d;
    color: white;
    padding: 30px;
    border-radius: 12px;
    margin-bottom: 24px;
}

.header p {
    color: #cbd5e1;
}

.metrics {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
    gap: 20px;
    margin-bottom: 24px;
}

.metric {
    background: white;
    border-radius: 10px;
    padding: 22px;
    border: 1px solid #e2e8f0;
}

.metric h2 {
    font-size: 36px;
    margin: 10px 0 0;
}

.section {
    background: white;
    padding: 24px;
    border-radius: 10px;
    margin-bottom: 24px;
    overflow-x: auto;
}

.high { color: #dc2626; }
.medium { color: #d97706; }
.review { color: #0284c7; }
.healthy { color: #16a34a; }

table {
    border-collapse: collapse;
    width: 100%;
    font-size: 14px;
}

th {
    background: #14263d;
    color: white;
    text-align: left;
    padding: 14px;
}

td {
    padding: 14px;
    border-bottom: 1px solid #e2e8f0;
}

tr:nth-child(even) {
    background: #f8fafc;
}

.bar {
    background: #e2e8f0;
    border-radius: 5px;
    margin: 8px 0 18px;
    height: 16px;
    overflow: hidden;
}

.bar-fill {
    height: 100%;
    border-radius: 5px;
}

.footer {
    text-align: center;
    color: #64748b;
    font-size: 13px;
    padding: 15px;
}

</style>
</head>

<body>
<div class="container">

    <div class="header">
        <h1>Microsoft 365 Security Auditor</h1>
        <p>Identity Security Posture Assessment</p>
        <p>Mode: $ModeLabel |
        Audit Date: $($AuditDate.ToString("yyyy-MM-dd"))</p>
        <p>$ScopeNote</p>
        <p>$AssetScope</p>
    </div>

    <div class="metrics">

        <div class="metric">
            Users Scanned
            <h2>$($Users.Count)</h2>
        </div>

        <div class="metric">
            Total Findings
            <h2>$($Findings.Count)</h2>
        </div>

        <div class="metric">
            High Severity
            <h2 class="high">$HighCount</h2>
        </div>

        <div class="metric">
            Users Without Findings
            <h2 class="healthy">$($HealthyUsers.Count)</h2>
        </div>

    </div>

    <div class="section">

        <h2>Findings by Severity</h2>

        <strong class="high">High: $HighCount</strong>
        <div class="bar">
            <div class="bar-fill"
            style="width: ${HighPercent}%; background: #dc2626;">
            </div>
        </div>

        <strong class="medium">Medium: $MediumCount</strong>
        <div class="bar">
            <div class="bar-fill"
            style="width: ${MediumPercent}%; background: #d97706;">
            </div>
        </div>

        <strong class="review">Review: $ReviewCount</strong>
        <div class="bar">
            <div class="bar-fill"
            style="width: ${ReviewPercent}%; background: #0284c7;">
            </div>
        </div>

    </div>

    <div class="section">
        <h2>Security Findings and Recommendations</h2>
        $FindingsTable
    </div>

    <div class="section">
        <h2 class="healthy">Users Without Findings</h2>
        $HealthyTable
        <p>No findings means that none of the current
        detection rules were triggered. It does not
        guarantee that an account is completely secure.</p>
    </div>

    <div class="footer">
        Microsoft 365 Security Auditor | Release candidate<br>
        Rules and severities are custom lab assessment criteria.
    </div>

</div>
</body>
</html>
"@

# Save the dashboard
$Html | Set-Content -Path $HtmlPath -Encoding UTF8

Write-Host "`nHTML dashboard saved:" -ForegroundColor Green
Write-Host $HtmlPath

# Open the dashboard in the default browser
Invoke-Item $HtmlPath
