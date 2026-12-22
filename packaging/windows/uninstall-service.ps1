<#
.SYNOPSIS
  Removes the sigilen-agentd Windows service.

.DESCRIPTION
  Run it from an elevated PowerShell window. It keeps the state folder (the
  connector's credentials and keys) unless -Purge is given, and never
  removes the program folder.
#>
[CmdletBinding()]
param(
    [string]$StateDir = (Join-Path $env:ProgramData 'sigilen-agentd'),
    # Also deletes the state folder: the host must then be enrolled again.
    [switch]$Purge
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$name = 'sigilen-agentd'

$identity = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $identity.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this script from an elevated PowerShell window (Run as administrator).'
}

if (Get-Service -Name $name -ErrorAction SilentlyContinue) {
    Stop-Service -Name $name
    $output = & sc.exe delete $name 2>&1
    if ($LASTEXITCODE -ne 0) { throw "sc.exe delete failed with exit code ${LASTEXITCODE}: $output" }
    Write-Host "Removed the service $name."
} else {
    Write-Host "There is no service named $name."
}

if ($Purge) {
    # Only a folder that is this agent's own, which the install script requires
    # to be named after it: a mistyped -StateDir must not delete anything else.
    # Resolved from the current location, which .NET does not know.
    $StateDir = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($StateDir).TrimEnd('\')
    if ((Split-Path -Leaf $StateDir) -ne $name) {
        Write-Warning "$StateDir is not a folder named $name; it was not deleted."
    } elseif ((Test-Path -LiteralPath $StateDir) -and ((Get-Item -LiteralPath $StateDir -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        Write-Warning "$StateDir is a link or junction; it was not deleted."
    } elseif (Test-Path -LiteralPath (Join-Path $StateDir 'state.json') -PathType Leaf) {
        Remove-Item -LiteralPath $StateDir -Recurse -Force
        Write-Host "Deleted $StateDir."
    } elseif (Test-Path -LiteralPath $StateDir) {
        Write-Warning "$StateDir holds no state.json; it was not deleted."
    }
} elseif (Test-Path -LiteralPath $StateDir) {
    Write-Host "Kept $StateDir (credentials and keys). Run again with -Purge to delete it."
}
