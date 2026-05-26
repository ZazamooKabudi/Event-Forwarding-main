#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    WEF Security Analytics Platform - Enterprise Installer
.DESCRIPTION
    Installs the Windows Event Forwarding (WEF) Security Analytics Platform
    on-premise. Supports air-gapped environments with no internet access.
.PARAMETER InstallPath
    Installation directory. Default: C:\Program Files\WEF
.PARAMETER DataPath
    Data directory for database and logs. Default: C:\ProgramData\WEF
.PARAMETER Port
    HTTP port for the platform. Default: 5199
.PARAMETER ServiceUser
    Windows service account (SYSTEM or a domain account)
.PARAMETER SkipDotNet
    Skip .NET 8 runtime check (use if pre-installed offline)
.EXAMPLE
    .\Install-WEF.ps1 -Port 5199 -ServiceUser "CORP\svc-wef"
#>

[CmdletBinding()]
param(
    [string]$InstallPath = "C:\Program Files\WEF",
    [string]$DataPath = "C:\ProgramData\WEF",
    [int]$Port = 5199,
    [string]$ServiceUser = "LocalSystem",
    [string]$ServicePassword = "",
    [switch]$SkipDotNet,
    [switch]$Uninstall,
    [switch]$Upgrade
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$ServiceName = "WEFSecurityAnalytics"
$ServiceDisplayName = "WEF Security Analytics Platform"
$ServiceDescription = "Enterprise Windows Event Forwarding and AI-assisted Security Analytics"
$BinaryPath = Join-Path $InstallPath "WEF.Server.exe"
$LogPath = Join-Path $DataPath "logs"
$DbPath = Join-Path $DataPath "data"
$CertPath = Join-Path $DataPath "certs"
$BackupPath = Join-Path $DataPath "backups"

function Write-Banner {
    $banner = @"

  ██╗    ██╗███████╗███████╗    ███████╗███████╗ ██████╗
  ██║    ██║██╔════╝██╔════╝    ██╔════╝██╔════╝██╔════╝
  ██║ █╗ ██║█████╗  █████╗      ███████╗█████╗  ██║
  ██║███╗██║██╔══╝  ██╔══╝      ╚════██║██╔══╝  ██║
  ╚███╔███╔╝███████╗██║         ███████║███████╗╚██████╗
   ╚══╝╚══╝ ╚══════╝╚═╝         ╚══════╝╚══════╝ ╚═════╝

  Security Analytics Platform - Enterprise Installer v1.0
  =========================================================
"@
    Write-Host $banner -ForegroundColor Cyan
}

function Write-Step([string]$Message) {
    Write-Host "`n[*] $Message" -ForegroundColor Yellow
}

function Write-Success([string]$Message) {
    Write-Host "[+] $Message" -ForegroundColor Green
}

function Write-Fail([string]$Message) {
    Write-Host "[-] ERROR: $Message" -ForegroundColor Red
}

function Write-Info([string]$Message) {
    Write-Host "    $Message" -ForegroundColor Gray
}

function Test-DotNetRuntime {
    Write-Step "Checking .NET 8 Runtime..."
    try {
        $runtimes = dotnet --list-runtimes 2>&1
        if ($runtimes -match "Microsoft\.AspNetCore\.App 8\.") {
            Write-Success ".NET 8 Runtime found"
            return $true
        } else {
            Write-Fail ".NET 8 Runtime not found"
            Write-Info "Download from: https://dotnet.microsoft.com/download/dotnet/8.0"
            Write-Info "For air-gapped: copy dotnet-hosting-8.x.x-win.exe to this machine"
            return $false
        }
    } catch {
        Write-Fail ".NET not installed"
        return $false
    }
}

function New-Directories {
    Write-Step "Creating directories..."
    $dirs = @($InstallPath, $LogPath, $DbPath, $CertPath, $BackupPath,
              (Join-Path $DataPath "keys"), (Join-Path $DataPath "exports"))
    foreach ($dir in $dirs) {
        if (-not (Test-Path $dir)) {
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
            Write-Info "Created: $dir"
        }
    }

    # Set restrictive ACLs on sensitive directories
    foreach ($sensitiveDir in @($DbPath, (Join-Path $DataPath "keys"))) {
        $acl = Get-Acl $sensitiveDir
        $acl.SetAccessRuleProtection($true, $false)

        # Allow SYSTEM full control
        $systemRule = New-Object System.Security.AccessControl.FileSystemAccessRule(
            "NT AUTHORITY\SYSTEM", "FullControl", "ContainerInherit,ObjectInherit", "None", "Allow")
        $acl.AddAccessRule($systemRule)

        # Allow Administrators full control
        $adminRule = New-Object System.Security.AccessControl.FileSystemAccessRule(
            "BUILTIN\Administrators", "FullControl", "ContainerInherit,ObjectInherit", "None", "Allow")
        $acl.AddAccessRule($adminRule)

        Set-Acl -Path $sensitiveDir -AclObject $acl
    }

    Write-Success "Directories created with security ACLs"
}

function Install-ApplicationFiles {
    Write-Step "Installing application files..."

    $sourceDir = Join-Path $PSScriptRoot "..\src\WEF.Server\publish"
    if (-not (Test-Path $sourceDir)) {
        $sourceDir = Join-Path $PSScriptRoot "publish"
    }

    if (-not (Test-Path $sourceDir)) {
        Write-Fail "Published application not found at: $sourceDir"
        Write-Info "Run: dotnet publish src\WEF.Server -c Release -o scripts\publish"
        throw "Application files not found"
    }

    Copy-Item -Path "$sourceDir\*" -Destination $InstallPath -Recurse -Force
    Write-Success "Application files installed to $InstallPath"
}

function Set-Configuration {
    Write-Step "Configuring application..."

    $configPath = Join-Path $InstallPath "appsettings.json"
    if (Test-Path $configPath) {
        $config = Get-Content $configPath | ConvertFrom-Json

        # Generate secure JWT key (256-bit)
        $jwtKey = [Convert]::ToBase64String([System.Security.Cryptography.RandomNumberGenerator]::GetBytes(64))

        $config.Jwt.Key = $jwtKey
        $config.Urls = "http://0.0.0.0:$Port"
        $config.Database.Path = Join-Path $DbPath "wef.db"
        $config.Serilog.WriteTo[1].Args.path = Join-Path $LogPath "wef-.log"

        $config | ConvertTo-Json -Depth 10 | Set-Content -Path $configPath -Encoding UTF8

        # Protect config file
        $configAcl = Get-Acl $configPath
        $configAcl.SetAccessRuleProtection($true, $false)
        $sysRule = New-Object System.Security.AccessControl.FileSystemAccessRule(
            "NT AUTHORITY\SYSTEM", "FullControl", "None", "None", "Allow")
        $configAcl.AddAccessRule($sysRule)
        Set-Acl -Path $configPath -AclObject $configAcl

        Write-Success "Configuration applied (JWT key auto-generated)"
    }
}

function Install-WindowsService {
    Write-Step "Installing Windows Service..."

    # Stop existing service if running
    if (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) {
        Write-Info "Stopping existing service..."
        Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
        & sc.exe delete $ServiceName | Out-Null
        Start-Sleep -Seconds 2
    }

    # Install service
    $binPathWithArgs = "`"$BinaryPath`""

    if ($ServiceUser -eq "LocalSystem" -or $ServiceUser -eq "") {
        New-Service -Name $ServiceName `
                    -DisplayName $ServiceDisplayName `
                    -Description $ServiceDescription `
                    -BinaryPathName $binPathWithArgs `
                    -StartupType Automatic | Out-Null
    } else {
        $secPassword = ConvertTo-SecureString $ServicePassword -AsPlainText -Force
        New-Service -Name $ServiceName `
                    -DisplayName $ServiceDisplayName `
                    -Description $ServiceDescription `
                    -BinaryPathName $binPathWithArgs `
                    -StartupType Automatic `
                    -Credential (New-Object PSCredential($ServiceUser, $secPassword)) | Out-Null
    }

    # Configure recovery actions (restart on failure)
    & sc.exe failure $ServiceName reset=86400 actions=restart/5000/restart/10000/restart/30000 | Out-Null

    Write-Success "Windows Service installed: $ServiceName"
}

function Set-FirewallRule {
    Write-Step "Configuring Windows Firewall..."

    # Remove existing rule
    Remove-NetFirewallRule -DisplayName "WEF Security Analytics" -ErrorAction SilentlyContinue

    # Allow inbound on configured port
    New-NetFirewallRule `
        -DisplayName "WEF Security Analytics" `
        -Direction Inbound `
        -Protocol TCP `
        -LocalPort $Port `
        -Action Allow `
        -Profile Any `
        -Description "WEF Security Analytics Platform - Port $Port" | Out-Null

    Write-Success "Firewall rule added for port $Port"
}

function Set-WinRmAccess {
    Write-Step "Configuring WinRM for remote collection..."

    # Enable PowerShell remoting for local management
    Enable-PSRemoting -Force -SkipNetworkProfileCheck -ErrorAction SilentlyContinue

    Write-Info "To collect events from remote machines, run on each target:"
    Write-Info "  Enable-PSRemoting -Force"
    Write-Info "  Set-Item WSMan:\localhost\Client\TrustedHosts -Value 'wef-server' -Force"
    Write-Info ""
    Write-Info "For domain environments, WinRM is typically already enabled via GPO."
    Write-Success "WinRM configured"
}

function Start-WEFService {
    Write-Step "Starting WEF Security Analytics service..."
    Start-Service -Name $ServiceName
    Start-Sleep -Seconds 3

    $service = Get-Service -Name $ServiceName
    if ($service.Status -eq "Running") {
        Write-Success "Service started successfully"
    } else {
        Write-Fail "Service failed to start. Check Event Viewer > Application log"
    }
}

function Invoke-Uninstall {
    Write-Step "Uninstalling WEF Security Analytics..."

    # Stop and remove service
    if (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) {
        Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
        & sc.exe delete $ServiceName | Out-Null
        Write-Success "Service removed"
    }

    # Remove firewall rule
    Remove-NetFirewallRule -DisplayName "WEF Security Analytics" -ErrorAction SilentlyContinue
    Write-Success "Firewall rule removed"

    # Remove install directory (keep data)
    if (Test-Path $InstallPath) {
        Remove-Item -Path $InstallPath -Recurse -Force
        Write-Success "Application files removed"
    }

    Write-Info "Data directory preserved at: $DataPath"
    Write-Info "To completely remove data: Remove-Item -Path '$DataPath' -Recurse -Force"
    Write-Success "Uninstall complete"
}

function Invoke-Backup {
    Write-Step "Creating backup before upgrade..."
    $timestamp = Get-Date -Format "yyyyMMdd-HHmmss"
    $backupDir = Join-Path $BackupPath "backup-$timestamp"
    New-Item -ItemType Directory -Path $backupDir -Force | Out-Null

    # Backup database
    if (Test-Path $DbPath) {
        Copy-Item -Path "$DbPath\*" -Destination $backupDir -Recurse -Force
    }

    # Backup config
    $configPath = Join-Path $InstallPath "appsettings.json"
    if (Test-Path $configPath) {
        Copy-Item -Path $configPath -Destination $backupDir -Force
    }

    Write-Success "Backup created: $backupDir"
}

function Show-PostInstall {
    Write-Host "`n" -NoNewline
    Write-Host "═══════════════════════════════════════════════════════════" -ForegroundColor Cyan
    Write-Host "   WEF Security Analytics Platform - Installation Complete " -ForegroundColor Green
    Write-Host "═══════════════════════════════════════════════════════════" -ForegroundColor Cyan
    Write-Host ""
    Write-Host "  Access the platform:" -ForegroundColor White
    Write-Host "  URL: http://$(hostname):$Port" -ForegroundColor Cyan
    Write-Host ""
    Write-Host "  Default credentials:" -ForegroundColor White
    Write-Host "  Username: eventadmin" -ForegroundColor Yellow
    Write-Host "  Password: /'12!@" -ForegroundColor Yellow
    Write-Host ""
    Write-Host "  IMPORTANT SECURITY ACTIONS:" -ForegroundColor Red
    Write-Host "  1. Change the default password immediately on first login" -ForegroundColor Red
    Write-Host "  2. Configure Active Directory in Settings > AD Configuration" -ForegroundColor Red
    Write-Host "  3. Add collection credentials in Settings > Credentials" -ForegroundColor Red
    Write-Host "  4. Enable TLS for production deployments" -ForegroundColor Red
    Write-Host ""
    Write-Host "  Installation paths:" -ForegroundColor Gray
    Write-Host "  App:  $InstallPath" -ForegroundColor Gray
    Write-Host "  Data: $DataPath" -ForegroundColor Gray
    Write-Host "  Logs: $LogPath" -ForegroundColor Gray
    Write-Host ""
    Write-Host "  Service management:" -ForegroundColor Gray
    Write-Host "  Start:   Start-Service $ServiceName" -ForegroundColor Gray
    Write-Host "  Stop:    Stop-Service $ServiceName" -ForegroundColor Gray
    Write-Host "  Status:  Get-Service $ServiceName" -ForegroundColor Gray
    Write-Host ""
}

# ============================================================
# MAIN EXECUTION
# ============================================================

Write-Banner

if ($Uninstall) {
    Invoke-Uninstall
    exit 0
}

if ($Upgrade) {
    Invoke-Backup
    Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
}

# Check prerequisites
if (-not $SkipDotNet) {
    if (-not (Test-DotNetRuntime)) {
        Write-Fail "Prerequisites not met. Aborting installation."
        exit 1
    }
}

try {
    New-Directories
    Install-ApplicationFiles
    Set-Configuration
    Install-WindowsService
    Set-FirewallRule
    Set-WinRmAccess
    Start-WEFService
    Show-PostInstall
}
catch {
    Write-Fail "Installation failed: $_"
    Write-Info $_.ScriptStackTrace
    exit 1
}
