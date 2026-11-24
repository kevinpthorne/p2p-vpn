# Run this packaged script as Administrator for the initial trusted installation.
# The unprivileged shell may invoke only the fixed installed copy with -StartOnly.
[CmdletBinding()]
param([switch]$StartOnly)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$serviceName = 'p2p-vpn'
$installRoot = Join-Path $env:ProgramFiles 'p2p-vpn'
$dataRoot = Join-Path $env:ProgramData 'p2p-vpn'
$daemonPath = Join-Path $installRoot 'p2p-vpn.exe'
$installedScript = Join-Path $installRoot 'install-service.ps1'
$binaryPath = '"{0}" -gui -gui-host 127.0.0.1 -gui-port 4040 -no-browser -data-dir "{1}"' -f $daemonPath, $dataRoot
$admin = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $admin.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Administrator authorization is required. Run the trusted packaged installer from an elevated PowerShell.'
}

function Assert-NoReparsePoint([string]$Path) {
    $current = [IO.Path]::GetFullPath($Path)
    while ($current) {
        if (Test-Path -LiteralPath $current) {
            if ((Get-Item -LiteralPath $current -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {
                throw "Refusing a symlink/junction in the installed path: $current"
            }
        }
        $parent = Split-Path -Parent $current
        if ($parent -eq $current) { break }
        $current = $parent
    }
}

function Set-PrivateAcl([string]$Path, [bool]$AllowUsersRead) {
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetAccessRuleProtection($true, $false)
    $acl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
    $inherit = [Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit'
    $propagation = [Security.AccessControl.PropagationFlags]::None
    foreach ($sid in @('S-1-5-18', 'S-1-5-32-544')) {
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            [Security.Principal.SecurityIdentifier]::new($sid), 'FullControl', $inherit, $propagation, 'Allow'))
    }
    if ($AllowUsersRead) {
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            [Security.Principal.SecurityIdentifier]::new('S-1-5-32-545'), 'ReadAndExecute', $inherit, $propagation, 'Allow'))
    }
    Set-Acl -LiteralPath $Path -AclObject $acl
}

function Assert-PackageSignature([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw "Missing packaged file: $Path" }
    Assert-NoReparsePoint $Path
    $signature = Get-AuthenticodeSignature -LiteralPath $Path
    if ($signature.Status -eq 'NotSigned') {
        Write-Warning "$Path is unsigned. This local build has no authenticated publisher; install only from a trusted distribution channel."
    } elseif ($signature.Status -ne 'Valid') {
        throw "Invalid package signature on ${Path}: $($signature.Status)"
    }
}

function Assert-WebView2 {
    # Evergreen WebView2 runtime registration, including 32-bit registration.
    $client = '{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}'
    $keys = @(
        "HKLM:\SOFTWARE\Microsoft\EdgeUpdate\Clients\$client",
        "HKLM:\SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\$client"
    )
    foreach ($key in $keys) {
        $runtime = Get-ItemProperty -LiteralPath $key -Name pv -ErrorAction SilentlyContinue
        if ($null -ne $runtime -and $runtime.pv -and $runtime.pv -ne '0.0.0.0') { return }
    }
    throw 'Microsoft Edge WebView2 Evergreen Runtime must be installed system-wide from Microsoft before installing/starting the desktop client. No runtime is downloaded by this installer.'
}

function Get-TapRegistryAdapters {
    $class = 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}'
    foreach ($key in Get-ChildItem -LiteralPath $class) {
        $properties = Get-ItemProperty -LiteralPath $key.PSPath
        if ($properties.PSObject.Properties['ComponentId'] -and $properties.ComponentId -eq 'tap0901' -and $properties.PSObject.Properties['NetCfgInstanceId']) {
            $properties
        }
    }
}

function Assert-SignedTapDriver {
    $signedDrivers = @(Get-CimInstance Win32_PnPSignedDriver -Filter "DeviceClass = 'NET'")
    $networkAdapters = @(Get-CimInstance Win32_NetworkAdapter)
    foreach ($tap in @(Get-TapRegistryAdapters)) {
        $adapter = $networkAdapters | Where-Object { $_.GUID -eq $tap.NetCfgInstanceId } | Select-Object -First 1
        if ($null -eq $adapter) { continue }
        $driver = $signedDrivers | Where-Object { $_.DeviceID -eq $adapter.PNPDeviceID -and $_.IsSigned -eq $true -and $_.DriverProviderName -match 'OpenVPN|TAP-Windows' } | Select-Object -First 1
        if ($null -ne $driver) { return }
    }
    throw 'A signed OpenVPN TAP-Windows6 (tap0901) driver must already be installed, with its device registered. Install the official signed driver; service registration does not install a working VPN driver.'
}

function Get-TrustedTapctl {
    foreach ($candidate in @(
        (Join-Path $env:ProgramFiles 'TAP-Windows\bin\tapctl.exe'),
        (Join-Path $env:ProgramFiles 'OpenVPN\bin\tapctl.exe')
    )) {
        if (-not (Test-Path -LiteralPath $candidate -PathType Leaf)) { continue }
        Assert-NoReparsePoint $candidate
        $signature = Get-AuthenticodeSignature -LiteralPath $candidate
        if ($signature.Status -eq 'Valid' -and $signature.SignerCertificate.Subject -match 'OpenVPN') { return $candidate }
    }
    throw 'The official signed OpenVPN tapctl.exe is required in Program Files\TAP-Windows\bin or Program Files\OpenVPN\bin. Install the trusted OpenVPN TAP-Windows6 tools; no kernel binary is downloaded.'
}

function Assert-NamedTapAdapter {
    $named = @(Get-CimInstance Win32_NetworkAdapter -Filter "NetConnectionID = 'p2p-vpn'")
    if ($named.Count -ne 1) { throw 'Exactly one dedicated adapter named p2p-vpn is required.' }
    $matching = @(Get-TapRegistryAdapters | Where-Object { $_.NetCfgInstanceId -eq $named[0].GUID })
    if ($matching.Count -ne 1) { throw 'The adapter named p2p-vpn is not a TAP-Windows6 tap0901 adapter. Refusing to use or rename an unrelated adapter.' }
    $driver = Get-CimInstance Win32_PnPSignedDriver | Where-Object { $_.DeviceID -eq $named[0].PNPDeviceID -and $_.IsSigned -eq $true -and $_.DriverProviderName -match 'OpenVPN|TAP-Windows' }
    if ($null -eq $driver) { throw 'The dedicated p2p-vpn TAP adapter does not have a signed OpenVPN TAP-Windows6 driver.' }
}

function Assert-ServiceConfiguration {
    $service = Get-CimInstance Win32_Service -Filter "Name = 'p2p-vpn'"
    if ($null -eq $service -or $service.PathName -ne $binaryPath -or $service.StartName -ne 'LocalSystem') {
        throw 'The fixed P2P VPN service is absent or has unexpected arguments/account. Reinstall the trusted package as Administrator.'
    }
}

Assert-NoReparsePoint $installRoot
Assert-NoReparsePoint $dataRoot
Assert-WebView2
Assert-SignedTapDriver
$tapctl = Get-TrustedTapctl

if ($StartOnly) {
    if ([IO.Path]::GetFullPath($PSCommandPath) -ine [IO.Path]::GetFullPath($installedScript)) {
        throw '-StartOnly is allowed only on the fixed administrator-installed script in Program Files\p2p-vpn.'
    }
    Assert-NamedTapAdapter
    Assert-ServiceConfiguration
    Start-Service -Name $serviceName
    (Get-Service -Name $serviceName).WaitForStatus('Running', [TimeSpan]::FromSeconds(30))
    Write-Output 'The installed P2P VPN service is running.'
    exit 0
}

$sourceDaemon = Join-Path $PSScriptRoot 'p2p-vpn.exe'
if (-not (Test-Path -LiteralPath $sourceDaemon)) { $sourceDaemon = Join-Path $PSScriptRoot '..\..\..\p2p-vpn.exe' }
$sourceUninstaller = Join-Path $PSScriptRoot 'uninstall-service.ps1'
Assert-PackageSignature $sourceDaemon
Assert-PackageSignature $PSCommandPath
Assert-PackageSignature $sourceUninstaller
if ([IO.Path]::GetFullPath($sourceDaemon) -ieq [IO.Path]::GetFullPath($daemonPath)) {
    throw 'For installation/upgrades, run the trusted packaged installer outside the installed directory; the installed copy is for -StartOnly.'
}

$existing = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
if ($null -ne $existing) {
    Stop-Service -Name $serviceName
    $existing.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
}
$named = @(Get-CimInstance Win32_NetworkAdapter -Filter "NetConnectionID = 'p2p-vpn'")
if ($named.Count -eq 0) {
    # PnP hardware ID differs from the driver's registry ComponentId (tap0901).
    & $tapctl create --hwid 'root\tap0901' --name p2p-vpn
    if ($LASTEXITCODE -ne 0) { throw "tapctl could not create the dedicated adapter (exit $LASTEXITCODE)." }
}
Assert-NamedTapAdapter

New-Item -ItemType Directory -Path $installRoot -Force | Out-Null
New-Item -ItemType Directory -Path $dataRoot -Force | Out-Null
Set-PrivateAcl $installRoot $true
Set-PrivateAcl $dataRoot $false
# Reset inherited/explicit ACLs on existing data children without traversing links.
$children = @(Get-ChildItem -LiteralPath $dataRoot -Force -Recurse)
foreach ($child in $children) { Assert-NoReparsePoint $child.FullName }
if ($children.Count -gt 0) {
    & icacls.exe $dataRoot /setowner '*S-1-5-32-544' /T /Q
    if ($LASTEXITCODE -ne 0) { throw 'Could not set administrator ownership on existing service data.' }
    & icacls.exe "$dataRoot\*" /reset /T /Q
    if ($LASTEXITCODE -ne 0) { throw 'Could not restrict existing service data ACLs.' }
}
foreach ($entry in @(
    @($sourceDaemon, $daemonPath),
    @($PSCommandPath, $installedScript),
    @($sourceUninstaller, (Join-Path $installRoot 'uninstall-service.ps1'))
)) {
    Assert-NoReparsePoint $entry[1]
    Copy-Item -LiteralPath $entry[0] -Destination $entry[1] -Force
    & icacls.exe $entry[1] /setowner '*S-1-5-32-544' /Q
    if ($LASTEXITCODE -ne 0) { throw "Could not set administrator ownership: $($entry[1])" }
    & icacls.exe $entry[1] /reset /Q
    if ($LASTEXITCODE -ne 0) { throw "Could not protect installed file: $($entry[1])" }
}
if ($null -eq $existing) {
    New-Service -Name $serviceName -DisplayName 'P2P VPN' -BinaryPathName $binaryPath -StartupType Automatic -Description 'Privileged P2P VPN engine with a loopback-only management dashboard.' | Out-Null
} else {
    # CIM preserves the embedded executable/data-directory quotes on both
    # Windows PowerShell 5.1 and PowerShell 7 (native sc.exe argument quoting differs).
    $configuration = Invoke-CimMethod -InputObject (Get-CimInstance Win32_Service -Filter "Name = 'p2p-vpn'") -MethodName Change -Arguments @{
        PathName = $binaryPath
        StartMode = 'Automatic'
        StartName = 'LocalSystem'
    }
    if ($configuration.ReturnValue -ne 0) { throw "Could not update the fixed Windows service configuration (code $($configuration.ReturnValue))." }
}
& sc.exe sdset $serviceName 'D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)'
if ($LASTEXITCODE -ne 0) { throw 'Could not restrict service control permissions.' }
Assert-ServiceConfiguration
Start-Service -Name $serviceName
(Get-Service -Name $serviceName).WaitForStatus('Running', [TimeSpan]::FromSeconds(30))
Write-Output 'Installed and started P2P VPN at http://127.0.0.1:4040/. The signed TAP driver and WebView2 runtime were prerequisites, not installed by service registration.'
