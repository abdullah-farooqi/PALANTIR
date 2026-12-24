#Requires -Version 5.1
<#
.SYNOPSIS
  Install the PALANTIR host collector as a Windows service that streams to the master.
.DESCRIPTION
  Run from an elevated PowerShell in a copy of the repository:

    .\scripts\Install-Collector.ps1 -MasterUrl https://master:8444 -MasterCa .\palantir-ca.crt

  The collector only connects out. It listens on 127.0.0.1 only and no firewall rule is made.
  To register the host, the enroll token is taken from PALANTIR_ENROLL_TOKEN or asked for without echo. It is
  never put on a command line or written to a file. The host's own key is made here and kept in
  %ProgramData%\PALANTIR\config, which only SYSTEM and Administrators can open.

  Running it again upgrades the service and keeps the key and the master address.
.PARAMETER WinSW
  A WinSW-x64.exe (version 2.12.0) already on this machine. Without it the file is downloaded from GitHub.
  Either way it must have the pinned SHA-256.
.PARAMETER DryRun
  Show every step and change nothing. Needs no elevation.
.PARAMETER Uninstall
  Remove the service and the program. The key stays, so a reinstall is the same host.
#>
[CmdletBinding()]
param(
    [string]$MasterUrl = $env:PALANTIR_MASTER_URL,
    [string]$MasterCa = $env:PALANTIR_MASTER_CA,
    [string]$WinSW,
    [switch]$DryRun,
    [switch]$Uninstall,
    [string]$InstallDir = "$env:ProgramFiles\PALANTIR",
    [string]$DataDir = "$env:ProgramData\PALANTIR",
    [int]$Port = 20000
)

$ErrorActionPreference = 'Stop'
$ServiceName = 'palantir-collector'
$WinSWUrl = 'https://github.com/winsw/winsw/releases/download/v2.12.0/WinSW-x64.exe'
$WinSWSha256 = '05b82d46ad331cc16bdc00de5c6332c1ef818df8ceefcd49c726553209b3a0da'
$RepoRoot = Split-Path $PSScriptRoot -Parent
# The GUID is the "Other Object Access Events" subcategory: its name is translated, the GUID is not.
$AuditCommand = 'auditpol /set /subcategory:"{0CCE9227-69AE-11D9-BED3-505054503030}" /success:enable'

function Test-Elevated {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    (New-Object Security.Principal.WindowsPrincipal($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Assert-MasterUrl([string]$Url) {
    # No spaces, quotes or %: WinSW expands %NAME% inside its settings file.
    if ($Url -cnotmatch '\Ahttps?://[A-Za-z0-9._~:\[\]/@+=,-]+\z') {
        throw "The master address must start with http:// or https:// and use only letters, digits and . _ ~ : [ ] / @ + = , -"
    }
}

function Find-Python {
    # Machine-wide installs only, and only under Program Files: the service runs as LocalSystem, so a Python that
    # an ordinary user can change would give that user the whole machine.
    $found = Get-ChildItem -Path 'HKLM:\SOFTWARE\Python\PythonCore' -ErrorAction SilentlyContinue | ForEach-Object {
        $version = $null
        if ([version]::TryParse($_.PSChildName, [ref]$version) -and $version -ge [version]'3.10') {
            $path = (Get-ItemProperty -Path (Join-Path $_.PSPath 'InstallPath') -ErrorAction SilentlyContinue).ExecutablePath
            if ($path -and $path.StartsWith("$env:ProgramFiles\", [StringComparison]::OrdinalIgnoreCase) -and (Test-Path -LiteralPath $path)) {
                [pscustomobject]@{ Version = $version; Path = $path }
            }
        }
    }
    ($found | Sort-Object Version -Descending | Select-Object -First 1).Path
}

function Assert-WinSWHash([string]$Path) {
    $hash = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLower()
    if ($hash -ne $WinSWSha256) { throw "$Path does not have the SHA-256 of WinSW 2.12.0 (got $hash). It is not used." }
}

function Protect-Folder([string]$Path) {
    # %ProgramData% lets any user create folders, so one that is already there may have been planted.
    $trusted = 'S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
    if (Test-Path -LiteralPath $Path) {
        $items = @(Get-Item -LiteralPath $Path -Force) + @(Get-ChildItem -LiteralPath $Path -Recurse -Force)
        if ($items | Where-Object { $_.Attributes -band [IO.FileAttributes]::ReparsePoint }) {
            throw "$Path holds a link to somewhere else. Remove it and run this again."
        }
        $owner = (Get-Acl -LiteralPath $Path).GetOwner([Security.Principal.SecurityIdentifier]).Value
        if ($trusted -notcontains $owner) { throw "$Path was made by an ordinary account. Rename or remove it and run this again." }
    }
    else { New-Item -ItemType Directory -Force -Path $Path | Out-Null }

    $acl = New-Object Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($sid in 'S-1-5-18', 'S-1-5-32-544') {
        $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule(
            (New-Object Security.Principal.SecurityIdentifier($sid)), 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
    }
    $acl.SetOwner((New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')))
    Set-Acl -LiteralPath $Path -AclObject $acl
    if (Get-ChildItem -LiteralPath $Path -Force | Select-Object -First 1) {
        & "$env:SystemRoot\System32\icacls.exe" "$Path\*" /setowner '*S-1-5-32-544' /T /C /Q | Out-Null
        if ($LASTEXITCODE) { throw "Could not take ownership of what is in $Path" }
        & "$env:SystemRoot\System32\icacls.exe" "$Path\*" /reset /T /C /Q | Out-Null
        if ($LASTEXITCODE) { throw "Could not reset the access list of what is in $Path" }
    }
}

function New-AgentKey([string]$File) {
    if ((Test-Path -LiteralPath $File) -and ((Get-Content -LiteralPath $File -TotalCount 1) -cmatch '\A[A-Za-z0-9._-]{32,256}\z')) { return }
    $bytes = New-Object byte[] 24
    $random = [Security.Cryptography.RandomNumberGenerator]::Create()
    try { $random.GetBytes($bytes) } finally { $random.Dispose() }
    $key = 'palantir-host-' + (($bytes | ForEach-Object { $_.ToString('x2') }) -join '')
    [IO.File]::WriteAllText($File, "$key`n", (New-Object Text.ASCIIEncoding))
}

function New-ServiceXml([string]$InstallDir, [string]$DataDir, [string]$MasterUrl, [string]$CaFile, [int]$Port) {
    $settings = [ordered]@{
        PALANTIR_STREAM           = '1'
        PALANTIR_MASTER_URL       = $MasterUrl
        PALANTIR_MASTER_CA        = $CaFile
        PALANTIR_AGENT_TOKEN_FILE = "$DataDir\config\agent.key"
        LOG_STATE                 = "$DataDir\log-offsets.json"
        PCAP_STORAGE_DIR          = "$DataDir\pcap"
        PCAP_ENABLED              = '0'
        PYTHONUNBUFFERED          = '1'
        PYTHONDONTWRITEBYTECODE   = '1'
    }
    $escape = { param($text) [Security.SecurityElement]::Escape($text) }
    $env_ = ($settings.GetEnumerator() | ForEach-Object { "  <env name=`"$($_.Key)`" value=`"$(& $escape $_.Value)`"/>" }) -join "`n"
    @"
<service>
  <id>$ServiceName</id>
  <name>PALANTIR Host Collector</name>
  <description>Sends this host's telemetry to the PALANTIR master. It accepts no connections from the network.</description>
  <executable>$(& $escape "$InstallDir\venv\Scripts\python.exe")</executable>
  <arguments>-m uvicorn app:app --host 127.0.0.1 --port $Port --no-access-log</arguments>
  <workingdirectory>$(& $escape "$InstallDir\agent")</workingdirectory>
$env_
  <startmode>Automatic</startmode>
  <onfailure action="restart" delay="10 sec"/>
  <onfailure action="restart" delay="30 sec"/>
  <onfailure action="restart" delay="60 sec"/>
  <resetfailure>1 hour</resetfailure>
  <stoptimeout>15 sec</stoptimeout>
  <logpath>$(& $escape "$DataDir\logs")</logpath>
  <log mode="roll-by-size">
    <sizeThreshold>10240</sizeThreshold>
    <keepFiles>8</keepFiles>
  </log>
</service>
"@
}

function Test-CollectorService { [bool](Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) }

function Invoke-ServiceTool([string]$Exe, [string]$Verb) {
    & $Exe $Verb
    if ($LASTEXITCODE) { throw "The service tool failed at '$Verb' (exit $LASTEXITCODE)" }
}

function Test-PortBusy([int]$Port) {
    [bool](Get-NetTCPConnection -State Listen -LocalPort $Port -ErrorAction SilentlyContinue)
}

function Install-Venv([string]$Python, [string]$Venv, [string]$Requirements) {
    & $Python -m venv $Venv
    if ($LASTEXITCODE) { throw 'Python could not make the virtual environment' }
    & "$Venv\Scripts\python.exe" -m pip install --quiet --disable-pip-version-check -r $Requirements
    if ($LASTEXITCODE) { throw 'pip could not install the requirements' }
}

function Read-EnrollToken {
    if ($env:PALANTIR_ENROLL_TOKEN) { return $env:PALANTIR_ENROLL_TOKEN.Trim() }
    foreach ($attempt in 1..3) {
        try { $secure = Read-Host -AsSecureString 'Enroll token from the master (empty: do not register now)' }
        catch { return '' }  # no one to ask
        $pointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
        try { $token = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($pointer).Trim() }
        finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($pointer) }
        # The master takes no token shorter than 32 characters: fewer means the paste did not arrive.
        if (-not $token -or $token.Length -ge 32) { return $token }
        Write-Warning "Only $($token.Length) character(s) arrived, and a token has at least 32. Paste with a right-click: Ctrl+V does not work here in every console."
    }
    throw 'The token did not arrive whole in three tries. The service is installed; set PALANTIR_ENROLL_TOKEN in this window and run this again.'
}

function Register-Host([string]$Python, [string]$AgentDir, [string]$KeyFile, [string]$MasterUrl, [string]$CaFile) {
    $token = Read-EnrollToken
    if (-not $token) {
        $id = & $Python -B "$AgentDir\register.py" --machine-id
        Write-Host "No registration sent; a host that is already registered stays registered. To register it, run this again with the enroll token, or add it on the master as stream://$id with the key in $KeyFile"
        return
    }
    $OutputEncoding = New-Object Text.UTF8Encoding($false)  # for the pipe to Python
    $env:PALANTIR_AGENT_TOKEN_FILE = $KeyFile
    try {
        $word = @{ master_url = $MasterUrl; enroll_token = $token; ca_file = $CaFile } | ConvertTo-Json -Compress |
            & $Python -B "$AgentDir\register.py"
        $code = $LASTEXITCODE
    }
    finally { Remove-Item Env:PALANTIR_AGENT_TOKEN_FILE -ErrorAction SilentlyContinue }
    if ($code) { throw "Registration $word. The service is installed; run this again to retry." }
    if ($word -eq 'pending') { Write-Host 'Registered. An administrator must now approve this host on the master (Dashboard).' }
    else { Write-Host "Registration: $word" }
}

function Get-ServiceSetting([string]$XmlFile, [string]$Name) {
    if (-not (Test-Path -LiteralPath $XmlFile)) { return '' }
    $xml = [xml](Get-Content -LiteralPath $XmlFile -Raw)
    [string]($xml.service.env | Where-Object { $_.name -eq $Name } | Select-Object -First 1).value
}

function Copy-Agent([string]$Source, [string]$Destination) {
    if (Test-Path -LiteralPath $Destination) { Remove-Item -LiteralPath $Destination -Recurse -Force }  # no stale modules
    foreach ($folder in '', 'collectors', 'platforms', 'routes') {
        $to = if ($folder) { Join-Path $Destination $folder } else { $Destination }
        New-Item -ItemType Directory -Force -Path $to | Out-Null
        Copy-Item -Path (Join-Path (Join-Path $Source $folder) '*.py') -Destination $to
    }
    Copy-Item -LiteralPath (Join-Path $Source 'requirements.txt') -Destination $Destination
}

function Invoke-CollectorSetup {
    param([string]$MasterUrl, [string]$MasterCa, [string]$WinSW, [switch]$DryRun, [switch]$Uninstall,
          [string]$InstallDir = "$env:ProgramFiles\PALANTIR", [string]$DataDir = "$env:ProgramData\PALANTIR", [int]$Port = 20000)

    $serviceDir = "$InstallDir\service"
    $serviceExe = "$serviceDir\$ServiceName.exe"
    $serviceXml = "$serviceDir\$ServiceName.xml"
    $agentDir = "$InstallDir\agent"
    $keyFile = "$DataDir\config\agent.key"

    if (-not $DryRun -and -not (Test-Elevated)) { throw 'Run this from an elevated PowerShell (Run as administrator), or add -DryRun to preview.' }

    if ($Uninstall) {
        if ($DryRun) { Write-Host "+ stop and remove the service $ServiceName, delete $InstallDir, keep $DataDir"; return }
        if (Test-CollectorService) {
            Invoke-ServiceTool $serviceExe 'stopwait'
            Invoke-ServiceTool $serviceExe 'uninstall'
        }
        if (Test-Path -LiteralPath $serviceExe) { Remove-Item -LiteralPath $InstallDir -Recurse -Force }
        Write-Host "Removed. The host's key and the logs are still in $DataDir; delete that folder to forget this host."
        return
    }

    $upgrade = Test-CollectorService
    if (-not $MasterUrl) { $MasterUrl = Get-ServiceSetting $serviceXml 'PALANTIR_MASTER_URL' }
    if (-not $MasterUrl) { throw 'Give the master address: -MasterUrl https://<master>:8444' }
    $MasterUrl = $MasterUrl.TrimEnd('/')
    Assert-MasterUrl $MasterUrl
    $caFile = ''
    if ($MasterCa) {
        if (-not (Test-Path -LiteralPath $MasterCa -PathType Leaf)) { throw "No certificate authority file at $MasterCa" }
        $caFile = "$DataDir\config\master-ca.crt"
    }
    else { $caFile = Get-ServiceSetting $serviceXml 'PALANTIR_MASTER_CA' }
    if ($MasterUrl -like 'http://*') { Write-Warning 'Plain http: the enroll token and everything this host sends can be read on the network. Use https outside a private test network.' }

    $python = Find-Python
    if (-not $python) { throw 'Python 3.10 or newer, installed for all users, is required. Install it with: winget install Python.Python.3.12 --scope machine' }
    if (-not $upgrade -and (Test-PortBusy $Port)) { throw "Port $Port on this machine is in use. Choose another with -Port." }

    if ($DryRun) {
        Write-Host "+ use $python"
        Write-Host "+ lock $InstallDir and $DataDir to SYSTEM and Administrators"
        if ($upgrade) { Write-Host "+ stop the service $ServiceName" }
        Write-Host "+ copy the agent to $agentDir, make $InstallDir\venv and install requirements.txt (pip downloads from PyPI)"
        Write-Host "+ make this host's key in $keyFile unless it is there"
        Write-Host "+ WinSW 2.12.0: $(if ($WinSW) { $WinSW } else { "download $WinSWUrl" }) (checked against SHA-256 $WinSWSha256)"
        Write-Host "+ write $serviceXml (streams to $MasterUrl, listens on 127.0.0.1:$Port)"
        Write-Host "+ $(if (-not $upgrade) { 'register the service as LocalSystem, then ' })start the service"
        Write-Host '+ register this host on the master (asks for the enroll token unless PALANTIR_ENROLL_TOKEN is set)'
        return
    }
    if ($WinSW -and -not (Test-Path -LiteralPath $WinSW -PathType Leaf)) { throw "No file at $WinSW" }
    if ($WinSW) { Assert-WinSWHash $WinSW }

    Protect-Folder $InstallDir
    Protect-Folder $DataDir
    New-Item -ItemType Directory -Force -Path "$DataDir\config", "$DataDir\logs", $serviceDir | Out-Null
    if ($upgrade) { Invoke-ServiceTool $serviceExe 'stopwait' }  # "stop" returns while the folder is still in use

    Copy-Agent (Join-Path $RepoRoot 'agent') $agentDir
    Install-Venv $python "$InstallDir\venv" "$agentDir\requirements.txt"
    New-AgentKey $keyFile
    if ($MasterCa) { Copy-Item -LiteralPath $MasterCa -Destination $caFile -Force }

    # The wrapper is checked where it will run from, a folder only administrators can write.
    if ($WinSW) { Copy-Item -LiteralPath $WinSW -Destination $serviceExe -Force }
    elseif (-not (Test-Path -LiteralPath $serviceExe)) {
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        Invoke-WebRequest -Uri $WinSWUrl -OutFile $serviceExe -UseBasicParsing
    }
    try { Assert-WinSWHash $serviceExe }
    catch { Remove-Item -LiteralPath $serviceExe -Force; throw }
    [IO.File]::WriteAllText($serviceXml, (New-ServiceXml -InstallDir $InstallDir -DataDir $DataDir -MasterUrl $MasterUrl -CaFile $caFile -Port $Port),
        (New-Object Text.UTF8Encoding($false)))

    if (-not $upgrade) { Invoke-ServiceTool $serviceExe 'install' }
    Invoke-ServiceTool $serviceExe 'start'
    Write-Host "The service $ServiceName is running. Its log is in $DataDir\logs (open it from an elevated shell)."
    Write-Host 'Scheduled-task events (4698) are only logged after this, which this script does not run for you:'
    Write-Host "  $AuditCommand"
    Register-Host "$InstallDir\venv\Scripts\python.exe" $agentDir $keyFile $MasterUrl $caFile
}

if ($MyInvocation.InvocationName -ne '.') {
    try {
        Invoke-CollectorSetup -MasterUrl $MasterUrl -MasterCa $MasterCa -WinSW $WinSW -DryRun:$DryRun -Uninstall:$Uninstall `
            -InstallDir $InstallDir -DataDir $DataDir -Port $Port
    }
    catch {
        Write-Host "ERROR: $($_.Exception.Message)" -ForegroundColor Red
        exit 1
    }
}
