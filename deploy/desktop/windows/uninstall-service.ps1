# Removes only the fixed P2P VPN service and its installed executable/scripts.
# Private profiles and the TAP driver/adapter are intentionally retained.
[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$admin = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $admin.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run the trusted service uninstaller from an elevated PowerShell.'
}
$installRoot = Join-Path $env:ProgramFiles 'p2p-vpn'
$dataRoot = Join-Path $env:ProgramData 'p2p-vpn'
$daemon = Join-Path $installRoot 'p2p-vpn.exe'
$expected = '"{0}" -gui -gui-host 127.0.0.1 -gui-port 4040 -no-browser -data-dir "{1}"' -f $daemon, $dataRoot
$current = [IO.Path]::GetFullPath($installRoot)
while ($current) {
    if ((Test-Path -LiteralPath $current) -and ((Get-Item -LiteralPath $current -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw "Refusing a symlink/junction in the installed path: $current"
    }
    $parent = Split-Path -Parent $current
    if ($parent -eq $current) { break }
    $current = $parent
}
$service = Get-CimInstance Win32_Service -Filter "Name = 'p2p-vpn'"
if ($null -ne $service) {
    if ($service.PathName -ne $expected -or $service.StartName -ne 'LocalSystem') {
        throw 'The service has unexpected arguments/account; refusing to stop or delete an unrelated configuration.'
    }
    $controller = Get-Service -Name p2p-vpn
    Stop-Service -Name p2p-vpn
    # SCM Stop invokes the Go service handler, which awaits shared Server.Stop.
    $controller.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
    $controller.Dispose()
    & sc.exe delete p2p-vpn
    if ($LASTEXITCODE -ne 0) { throw 'Windows could not delete the stopped P2P VPN service.' }
}
foreach ($name in @('p2p-vpn.exe', 'install-service.ps1', 'uninstall-service.ps1')) {
    $path = Join-Path $installRoot $name
    if (Test-Path -LiteralPath $path) {
        if ((Get-Item -LiteralPath $path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw "Refusing symlink/junction installed file: $path"
        }
        Remove-Item -LiteralPath $path -Force
    }
}
if ((Test-Path -LiteralPath $installRoot) -and @(Get-ChildItem -LiteralPath $installRoot -Force).Count -eq 0) {
    Remove-Item -LiteralPath $installRoot
}
Write-Output "Removed the P2P VPN service. Private data remains at $dataRoot; the dedicated TAP adapter, signed driver, and WebView2 runtime were not removed."
