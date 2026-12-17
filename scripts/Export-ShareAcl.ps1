#Requires -Version 7.0
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string[]]$Folder,
    [Parameter(Mandatory)][string]$Path
)

$ErrorActionPreference = 'Stop'
$Folder | ForEach-Object {
    $item = $_
    $directory = Get-Item -LiteralPath $item
    if (-not $directory.PSIsContainer) { throw "$item is not a directory." }
    foreach ($ace in (Get-Acl -LiteralPath $item).Access) {
        [pscustomobject]@{
            path = $directory.FullName
            identity = $ace.IdentityReference.Value
            rights = $ace.FileSystemRights.ToString()
            inherited = $ace.IsInherited
            propagation_flags = $ace.PropagationFlags.ToString()
            access_control_type = $ace.AccessControlType.ToString()
        }
    }
} | Export-Csv -LiteralPath $Path -NoTypeInformation -Encoding utf8
