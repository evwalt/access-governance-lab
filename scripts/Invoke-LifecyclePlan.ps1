#Requires -Version 7.0
<#
.SYNOPSIS
Reconcile approved directory changes from a lifecycle plan.
.DESCRIPTION
Preview is the default and requires no modules or connections. Apply requires a
connected Graph session, AD access for synced users, and an approved plan
bound to the tenant and AD server selected by the operator.
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][string]$PlanPath,
    [switch]$Apply,
    [Guid]$TenantId,
    [string]$ADServer,
    [string]$ADPath,
    [ValidatePattern('^[A-Z]{2}$')][string]$UsageLocation = 'US',
    [hashtable]$InitialPasswords = @{}
)

$ErrorActionPreference = 'Stop'
if (-not $Apply) { $WhatIfPreference = $true }

$plan = Get-Content -LiteralPath $PlanPath -Raw | ConvertFrom-Json -Depth 20
$today = [DateTime]::UtcNow.Date
foreach ($action in $plan.actions) {
    if (-not $action.ticket -or $action.identity_source -notin @('synced', 'cloud') -or
        $action.event -notin @('joiner', 'mover', 'leaver') -or $action.enabled -isnot [bool] -or
        ($action.event -eq 'leaver') -eq $action.enabled -or
        [DateTime]::ParseExact($action.effective, 'yyyy-MM-dd', $null) -gt $today) {
        throw "Invalid or future action for $($action.upn)."
    }
}
if ($Apply -and -not $WhatIfPreference) {
    if (-not $TenantId -or (Get-MgContext).TenantId -ne $TenantId.ToString()) {
        throw 'Connect to the tenant named by -TenantId before applying the plan.'
    }
    if ('synced' -in $plan.actions.identity_source) {
        if (-not $ADServer) { throw 'Specify -ADServer for synced identities.' }
        Import-Module ActiveDirectory
    }
    $skus = @{}
    if (@($plan.actions | Where-Object { $_.changes.licenses.add -or $_.changes.licenses.remove }).Count) {
        foreach ($sku in Get-MgSubscribedSku -All) { $skus[$sku.SkuPartNumber] = $sku.SkuId }
        foreach ($action in $plan.actions) {
            foreach ($name in @($action.changes.licenses.add) + @($action.changes.licenses.remove)) {
                if (-not $skus.ContainsKey($name)) { throw "Unknown tenant SKU: $name." }
            }
        }
    }
}

function Get-CloudUser($Action) {
    $escapedUpn = $Action.upn.Replace("'", "''")
    Get-MgUser -Filter "userPrincipalName eq '$escapedUpn'" -Property @(
        'id', 'employeeId', 'accountEnabled', 'onPremisesSyncEnabled', 'licenseAssignmentStates', 'usageLocation'
    ) -All
}

function Get-InitialPassword($Action) {
    $password = $InitialPasswords[$Action.employee_id]
    if ($password -isnot [securestring]) {
        throw "Provide an initial SecureString for employee $($Action.employee_id)."
    }
    $password
}

foreach ($action in $plan.actions) {
    $upn = $action.upn
    if (-not $PSCmdlet.ShouldProcess($upn, "$($action.event) using $($action.ticket)")) {
        Write-Output $action
        continue
    }
    $synced = $action.identity_source -eq 'synced'
    $cloud = Get-CloudUser $action
    if ($cloud -and ($cloud.EmployeeId -ne $action.employee_id -or
        [bool]$cloud.OnPremisesSyncEnabled -ne $synced)) {
        throw "Entra account $upn does not match the expected identity."
    }

    if ($action.changes.app_roles.add -or $action.changes.app_roles.remove) {
        Write-Output ([pscustomobject]@{ User = $upn; Ticket = $action.ticket; AppOwnerTask = $action.changes.app_roles })
    }

    if ($synced) {
        $sam = $action.sam_account_name
        $adUser = Get-ADUser -Server $ADServer -Filter { SamAccountName -eq $sam } -Properties EmployeeID
        if ($adUser -and ($adUser.EmployeeID -ne $action.employee_id -or $adUser.UserPrincipalName -ne $upn)) {
            throw "AD account $sam does not match the expected identity."
        }
        if (-not $adUser -and $action.enabled) {
            if (-not $ADPath) { throw 'Specify -ADPath to create a synced identity.' }
            $adUser = New-ADUser -Server $ADServer -Path $ADPath -Name $action.display_name `
                -DisplayName $action.display_name -SamAccountName $sam -UserPrincipalName $upn `
                -EmployeeID $action.employee_id -AccountPassword (Get-InitialPassword $action) `
                -ChangePasswordAtLogon $true -Enabled $false -PassThru
        }
        if ($adUser) {
            if (-not $action.enabled -and $adUser.Enabled) {
                Disable-ADAccount -Server $ADServer -Identity $adUser
            }
            $current = @(Get-ADPrincipalGroupMembership -Server $ADServer -Identity $adUser)
            foreach ($group in $action.changes.ad_groups.remove) {
                if ($group -in $current.SamAccountName) {
                    Remove-ADGroupMember -Server $ADServer -Identity $group -Members $adUser -Confirm:$false
                }
            }
            foreach ($group in $action.changes.ad_groups.add) {
                if ($group -notin $current.SamAccountName) {
                    Add-ADGroupMember -Server $ADServer -Identity $group -Members $adUser
                }
            }
            if ($action.enabled -and -not $adUser.Enabled) {
                Enable-ADAccount -Server $ADServer -Identity $adUser
            }
        }
        if (-not $cloud -or $cloud.AccountEnabled -ne $action.enabled) {
            Write-Warning "$upn is awaiting Entra synchronization. Verify Entra state and retry."
            if (-not $cloud) { continue }
        }
    } elseif (-not $cloud -and $action.enabled) {
        $password = Get-InitialPassword $action
        $cloud = New-MgUser -AccountEnabled:$false -DisplayName $action.display_name `
            -UserPrincipalName $upn -MailNickname $action.sam_account_name -EmployeeId $action.employee_id `
            -UsageLocation $UsageLocation -PasswordProfile @{
                Password = ConvertFrom-SecureString -SecureString $password -AsPlainText
                ForceChangePasswordNextSignIn = $true
            }
    } elseif (-not $cloud) {
        continue
    }

    if (-not $synced -and -not $action.enabled -and $cloud.AccountEnabled) {
        Update-MgUser -UserId $cloud.Id -AccountEnabled:$false
    }
    $directoryChanges = $action.changes.entra_groups
    if ($directoryChanges.add -or $directoryChanges.remove) {
        $groupIds = @(Get-MgUserMemberOf -UserId $cloud.Id -All | ForEach-Object Id)
        foreach ($group in $directoryChanges.remove) {
            if ($group -in $groupIds) { Remove-MgGroupMemberByRef -GroupId $group -DirectoryObjectId $cloud.Id }
        }
        foreach ($group in $directoryChanges.add) {
            if ($group -notin $groupIds) { New-MgGroupMember -GroupId $group -DirectoryObjectId $cloud.Id }
        }
    }

    $direct = @($cloud.LicenseAssignmentStates | Where-Object { -not $_.AssignedByGroup } | ForEach-Object SkuId)
    $add = @(foreach ($name in $action.changes.licenses.add) {
        if ($skus[$name] -notin $direct) { @{ SkuId = $skus[$name] } }
    })
    $remove = @(foreach ($name in $action.changes.licenses.remove) {
        if ($skus[$name] -in $direct) { $skus[$name] }
    })
    if ($add.Count -or $remove.Count) {
        if ($add.Count -and -not $cloud.UsageLocation) {
            Update-MgUser -UserId $cloud.Id -UsageLocation $UsageLocation
        }
        Set-MgUserLicense -UserId $cloud.Id -AddLicenses $add -RemoveLicenses $remove
    }
    if (-not $synced -and $action.enabled -and -not $cloud.AccountEnabled) {
        Update-MgUser -UserId $cloud.Id -AccountEnabled:$true
    }
}
