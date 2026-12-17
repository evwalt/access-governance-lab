#Requires -Version 7.0
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Path,
    [Parameter(Mandatory)][string]$Server,
    [string[]]$AdditionalProtectedGroupSid = @()
)

$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory
$domain = Get-ADDomain -Server $Server
$forest = Get-ADForest -Server $Server
$rootDomain = Get-ADDomain -Identity $forest.RootDomain -Server $forest.RootDomain
$protected = @(
    "$($domain.DomainSID)-512", "$($domain.DomainSID)-516", "$($domain.DomainSID)-521",
    "$($domain.DomainSID)-526", "$($rootDomain.DomainSID)-518", "$($rootDomain.DomainSID)-519",
    "$($rootDomain.DomainSID)-527", 'S-1-5-32-544', 'S-1-5-32-548',
    'S-1-5-32-549', 'S-1-5-32-550', 'S-1-5-32-551', 'S-1-5-32-552'
) + $AdditionalProtectedGroupSid

Get-ADUser -Filter * -Server $Server -Properties PasswordNeverExpires, ServicePrincipalName,
    TrustedForDelegation, LastLogonDate, whenCreated, adminCount, PasswordNotRequired |
    ForEach-Object {
        $user = $_
        # Authorization groups include transitive security group membership and the primary group.
        $groups = @(Get-ADAccountAuthorizationGroup -Server $Server -Identity $user |
            ForEach-Object { $_.SID.Value })
        [pscustomobject]@{
            SamAccountName = $user.SamAccountName
            SID = $user.SID.Value
            DistinguishedName = $user.DistinguishedName
            ObjectClass = $user.ObjectClass
            PasswordNeverExpires = $user.PasswordNeverExpires
            ServicePrincipalName = $user.ServicePrincipalName -join '|'
            TrustedForDelegation = $user.TrustedForDelegation
            LastLogonDate = if ($user.LastLogonDate) { $user.LastLogonDate.ToUniversalTime().ToString('o') }
            whenCreated = $user.whenCreated.ToUniversalTime().ToString('o')
            adminCount = $user.adminCount
            PasswordNotRequired = $user.PasswordNotRequired
            IsProtectedGroupMember = [bool]($groups | Where-Object { $_ -in $protected } | Select-Object -First 1)
            EffectiveGroupSids = $groups -join '|'
        }
    } | Export-Csv -LiteralPath $Path -NoTypeInformation -Encoding utf8
