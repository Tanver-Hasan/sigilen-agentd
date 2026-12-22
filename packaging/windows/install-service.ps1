<#
.SYNOPSIS
  Installs or updates the sigilen-agentd Windows service.

.DESCRIPTION
  Run it from an elevated PowerShell window, from the folder that holds
  sigilen-agentd.exe (under Program Files). It can be run again: an existing
  service is updated in place. The service is started only when this host is
  already enrolled; until then its start type is Manual, so a reboot does not
  start an agent that has nothing to run with.

  The service runs as LocalSystem with every privilege removed except
  SeChangeNotifyPrivilege. The state folder is restricted to SYSTEM and
  Administrators.

.EXAMPLE
  .\install-service.ps1

.EXAMPLE
  .\install-service.ps1 -BridgeConfig C:\ProgramData\sigilen-agentd\bridge.json -ReplaceScheduledTask
#>
[CmdletBinding()]
param(
    # Holds state.json, the agent's keys and agent.log. A folder of its own
    # named sigilen-agentd: the script takes over its permissions, and the
    # uninstall script can delete it.
    [string]$StateDir = (Join-Path $env:ProgramData 'sigilen-agentd'),
    # The directory bridge config; leave it out without a directory.
    [string]$BridgeConfig = '',
    # Removes the Scheduled Task named sigilen-agentd that earlier
    # instructions set up. Two agents must not run for one connector.
    [switch]$ReplaceScheduledTask
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$name = 'sigilen-agentd'
$sidSystem = 'S-1-5-18'
$sidAdministrators = 'S-1-5-32-544'

function Invoke-Native {
    param([string]$File, [string[]]$Arguments)
    $output = & $File @Arguments 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "$File $($Arguments -join ' ') failed with exit code ${LASTEXITCODE}: $output"
    }
}

$identity = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $identity.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this script from an elevated PowerShell window (Run as administrator).'
}

# A quote would end the quoted path in the service's command line.
foreach ($path in @($StateDir, $BridgeConfig)) {
    if ($path.Contains('"')) { throw "A path must not contain a quote: $path" }
}
if (-not [IO.Path]::IsPathRooted($StateDir)) { throw '-StateDir must be an absolute path.' }
$StateDir = [IO.Path]::GetFullPath($StateDir).TrimEnd('\')
if ((Split-Path -Leaf $StateDir) -ne $name) {
    throw "-StateDir must be a folder of the agent's own named $name, for example '$(Join-Path $StateDir $name)'."
}
if ($BridgeConfig) {
    if (-not [IO.Path]::IsPathRooted($BridgeConfig)) { throw '-BridgeConfig must be an absolute path.' }
    if (-not (Test-Path -LiteralPath $BridgeConfig -PathType Leaf)) { throw "Bridge config not found: $BridgeConfig" }
}

# LocalSystem must not run a program that other users could replace.
$installDir = $PSScriptRoot
if (-not $installDir.StartsWith($env:ProgramFiles + '\', [StringComparison]::OrdinalIgnoreCase)) {
    throw "Copy the release's files to '$env:ProgramFiles\$name' and run the script from there: other users may be able to change files in '$installDir'."
}
foreach ($file in @('sigilen-agentd.exe', 'sigilen-transport.exe')) {
    if (-not (Test-Path -LiteralPath (Join-Path $installDir $file) -PathType Leaf)) {
        throw "$file is missing from $installDir. Keep the release's files together."
    }
}

$task = Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
if ($task -and -not $ReplaceScheduledTask) {
    throw "A Scheduled Task named $name exists. Run the script again with -ReplaceScheduledTask to remove it; the state folder is kept."
}

# A junction or link would move the permission changes below to its target.
function Assert-NoLink {
    param([string]$Path)
    $item = Get-Item -LiteralPath $Path -Force
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw "$Path is a link or junction. Remove it and use a plain folder."
    }
    if ($item.PSIsContainer) {
        foreach ($child in (Get-ChildItem -LiteralPath $Path -Force)) { Assert-NoLink $child.FullName }
    }
}

# Any user can create a folder in ProgramData, so one that an ordinary user
# made (and may have filled) is refused. An administrator's own is taken over.
if (Test-Path -LiteralPath $StateDir) {
    Assert-NoLink $StateDir
    $owner = (Get-Acl -LiteralPath $StateDir).GetOwner([Security.Principal.SecurityIdentifier]).Value
    $me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    if (@($sidSystem, $sidAdministrators, $me) -notcontains $owner) {
        throw "$StateDir belongs to $owner, not to Administrators. Check what is in it, then run: icacls `"$StateDir`" /setowner *$sidAdministrators"
    }
} else {
    New-Item -ItemType Directory -Path $StateDir | Out-Null
}
# Only SYSTEM and Administrators keep access, also to the files inside: an
# account that could still write here could change what the service loads.
Invoke-Native icacls.exe @($StateDir, '/setowner', "*$sidAdministrators", '/T', '/L', '/Q')
Invoke-Native icacls.exe @($StateDir, '/inheritance:r', '/grant:r', "*${sidSystem}:(OI)(CI)F", "*${sidAdministrators}:(OI)(CI)F")
$other = (Get-Acl -LiteralPath $StateDir).GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) |
    ForEach-Object { $_.IdentityReference.Value } | Where-Object { $_ -ne $sidSystem -and $_ -ne $sidAdministrators } | Select-Object -Unique
foreach ($sid in $other) { Invoke-Native icacls.exe @($StateDir, '/remove', "*$sid") }
if (Get-ChildItem -LiteralPath $StateDir -Force) {
    # Looked at again: now nobody else can add a link.
    Assert-NoLink $StateDir
    Invoke-Native icacls.exe @((Join-Path $StateDir '*'), '/reset', '/T', '/L', '/Q')
}

if ($task) {
    Stop-ScheduledTask -TaskName $name
    Unregister-ScheduledTask -TaskName $name -Confirm:$false
    Write-Host "Removed the Scheduled Task $name."
}

$exe = Join-Path $installDir 'sigilen-agentd.exe'
$state = Join-Path $StateDir 'state.json'
$log = Join-Path $StateDir 'agent.log'
$command = "`"$exe`" service run --log-file `"$log`" --state `"$state`""
if ($BridgeConfig) { $command += " --bridge-config `"$BridgeConfig`"" }

$description = 'Sigilen connector agent: keeps the outbound tunnel to the Sigilen connector network.'
if (Get-Service -Name $name -ErrorAction SilentlyContinue) {
    Stop-Service -Name $name
    $service = Get-CimInstance -ClassName Win32_Service -Filter "Name='$name'"
    $result = Invoke-CimMethod -InputObject $service -MethodName Change -Arguments @{ PathName = $command; StartName = 'LocalSystem' }
    if ($result.ReturnValue -ne 0) { throw "The service could not be updated (Win32_Service.Change returned $($result.ReturnValue))." }
    Write-Host "Updated the service $name."
} else {
    New-Service -Name $name -DisplayName 'Sigilen connector agent' -Description $description -BinaryPathName $command -StartupType Manual | Out-Null
    Write-Host "Installed the service $name."
}

# Start after the network services once enrolled, drop every privilege but one,
# and restart after a crash or a reported failure (never after a requested stop).
$enrolled = Test-Path -LiteralPath $state -PathType Leaf
$startType = if ($enrolled) { 'delayed-auto' } else { 'demand' }
Invoke-Native sc.exe @('config', $name, 'start=', $startType)
Invoke-Native sc.exe @('privs', $name, 'SeChangeNotifyPrivilege')
Invoke-Native sc.exe @('failure', $name, 'reset=', '86400', 'actions=', 'restart/5000/restart/30000/restart/60000')
Invoke-Native sc.exe @('failureflag', $name, '1')

if ($enrolled) {
    Start-Service -Name $name
    Write-Host "Started. Check it with: & `"$exe`" status --state `"$state`""
} else {
    Write-Host 'Not started: this host is not enrolled yet. Enroll, then run this script again:'
    Write-Host "  Read-Host 'Enrollment code' | & `"$exe`" enroll --code-file - --control-plane <control plane URL> --state `"$state`""
    Write-Host "  & `"$PSCommandPath`"$(if ($BridgeConfig) { " -BridgeConfig `"$BridgeConfig`"" }) -StateDir `"$StateDir`""
}
