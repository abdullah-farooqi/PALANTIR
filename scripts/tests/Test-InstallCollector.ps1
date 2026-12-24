# Tests scripts/Install-Collector.ps1 without installing anything: the service tool, the venv, registration and the
# access lists are replaced, and everything is written under a temporary folder.
#   powershell -NoProfile -ExecutionPolicy Bypass -File scripts\tests\Test-InstallCollector.ps1
$ErrorActionPreference = 'Stop'
$script = Join-Path $PSScriptRoot '..\Install-Collector.ps1'
. $script

$work = Join-Path ([IO.Path]::GetTempPath()) ("palantir-test-" + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work | Out-Null
$failures = 0
function Check([string]$name, $condition) {
    if ($condition) { Write-Output "ok    $name" } else { Write-Output "FAIL  $name"; $script:failures++ }
}
function Refuses([scriptblock]$action) {
    try { & $action | Out-Null; return $false } catch { return $true }
}

try {
    # --- the checks that protect the host ----------------------------------------------------------------------------
    foreach ($bad in 'ftp://m', 'master', 'http://m/a b', 'http://m/%TEMP%', "http://m/`nx", 'http://m/"') {
        Check "refuses master address $($bad -replace "`n", '\n')" (Refuses { Assert-MasterUrl $bad })
    }
    foreach ($good in 'http://192.168.1.12:18765', 'https://master.local:8443', 'http://[fd00::1]:8000') {
        Check "accepts master address $good" (-not (Refuses { Assert-MasterUrl $good }))
    }

    $fake = Join-Path $work 'WinSW-x64.exe'
    Set-Content -LiteralPath $fake -Value 'not the real wrapper'
    Check 'a WinSW file with another SHA-256 is refused' (Refuses { Assert-WinSWHash $fake })
    Check 'the pinned SHA-256 is the 2.12.0 x64 one' ($WinSWSha256 -eq '05b82d46ad331cc16bdc00de5c6332c1ef818df8ceefcd49c726553209b3a0da')

    # --- the key ------------------------------------------------------------------------------------------------------
    $keyFile = Join-Path $work 'agent.key'
    $output = (New-AgentKey $keyFile *>&1 | Out-String)
    $key = Get-Content -LiteralPath $keyFile -TotalCount 1
    Check 'the host key has the form the master accepts' ($key -cmatch '^palantir-host-[0-9a-f]{48}$')
    Check 'the host key is never printed' (-not $output.Contains($key))
    New-AgentKey $keyFile | Out-Null
    Check 'the host key is kept on the next run' ((Get-Content -LiteralPath $keyFile -TotalCount 1) -eq $key)

    # --- the service definition ---------------------------------------------------------------------------------------
    [xml]$xml = New-ServiceXml -InstallDir 'C:\Program Files\PALANTIR' -DataDir 'C:\ProgramData\PALANTIR' `
        -MasterUrl 'https://master.local:8443' -CaFile 'C:\ProgramData\PALANTIR\config\master-ca.crt' -Port 20000
    $env_ = @{}; foreach ($item in $xml.service.env) { $env_[$item.name] = $item.value }
    Check 'the service streams to the master' ($env_.PALANTIR_STREAM -eq '1' -and $env_.PALANTIR_MASTER_URL -eq 'https://master.local:8443')
    Check 'the service is given the key file, not the key' ($env_.PALANTIR_AGENT_TOKEN_FILE -like '*config\agent.key' -and -not $env_.ContainsKey('PALANTIR_AGENT_TOKEN'))
    Check 'nothing can connect in from the network' ($xml.service.arguments -match '--host 127\.0\.0\.1 ')
    Check 'packet capture stays off' ($env_.PCAP_ENABLED -eq '0')
    Check 'the service restarts on failure' (@($xml.service.onfailure).Count -ge 1 -and $xml.service.onfailure[0].action -eq 'restart')
    Check 'the service log is rotated' ($xml.service.log.mode -eq 'roll-by-size' -and $xml.service.log.keepFiles)

    # --- install, upgrade, uninstall with the machine faked -------------------------------------------------------------
    $calls = New-Object System.Collections.Generic.List[string]
    $state = @{ service = $false }
    function Test-Elevated { $true }
    function Find-Python { 'C:\Program Files\Python312\python.exe' }
    function Test-PortBusy { $false }
    function Protect-Folder([string]$Path) { New-Item -ItemType Directory -Force -Path $Path | Out-Null; $calls.Add("protect $(Split-Path $Path -Leaf)") }
    function Install-Venv($Python, $Venv, $Requirements) { $calls.Add('venv') }
    function Test-CollectorService { $state.service }
    function Invoke-ServiceTool($Exe, [string]$Verb) {
        $calls.Add("service $Verb")
        if ($Verb -eq 'install') { $state.service = $true }
        if ($Verb -eq 'uninstall') { $state.service = $false }
    }
    function Register-Host($Python, $AgentDir, $KeyFile, $MasterUrl, $CaFile) { $calls.Add("register $MasterUrl") }
    $WinSWSha256 = (Get-FileHash -LiteralPath $fake -Algorithm SHA256).Hash.ToLower()
    $install = Join-Path $work 'install'; $data = Join-Path $work 'data'

    $output = (Invoke-CollectorSetup -MasterUrl 'http://192.0.2.1:18765' -WinSW $fake -InstallDir $install -DataDir $data -DryRun *>&1 | Out-String)
    Check 'a dry run changes nothing' (-not (Test-Path $install) -and -not (Test-Path $data) -and $calls.Count -eq 0)
    Check 'a dry run says what it would do' ($output -match 'service')

    $output = (Invoke-CollectorSetup -MasterUrl 'http://192.0.2.1:18765' -WinSW $fake -InstallDir $install -DataDir $data *>&1 | Out-String)
    $key = Get-Content -LiteralPath (Join-Path $data 'config\agent.key') -TotalCount 1
    Check 'the audit command for scheduled tasks is shown, not run' ($output -match 'auditpol /set /subcategory:"\{0CCE9227-' -and ($calls -join ',') -notmatch 'auditpol')
    Check 'the agent is copied' ((Test-Path (Join-Path $install 'agent\app.py')) -and (Test-Path (Join-Path $install 'agent\collectors\windows.py')))
    Check 'tests are not copied to the host' (-not (Test-Path (Join-Path $install 'agent\tests')))
    Check 'both folders are locked down before anything is put in them' ($calls[0] -like 'protect *' -and $calls[1] -like 'protect *')
    Check 'a new service is installed, then started' (($calls -join ',') -match 'service install,service start')
    Check 'the host is registered after the service starts' ($calls[$calls.Count - 1] -eq 'register http://192.0.2.1:18765')
    Check 'the key is not printed or written outside its file' (-not $output.Contains($key) -and -not (Get-Content (Join-Path $install 'service\palantir-collector.xml') -Raw).Contains($key))

    $calls.Clear()
    Invoke-CollectorSetup -WinSW $fake -InstallDir $install -DataDir $data *>&1 | Out-Null
    Check 'an upgrade keeps the master address it had' (($calls -join ',') -match 'register http://192\.0\.2\.1:18765')
    # "stop" returns while the old program still holds the folder that is about to be replaced.
    Check 'an upgrade waits for the service to stop, then starts the new code' (($calls -join ',') -match 'service stopwait,.*venv,.*service start' -and ($calls -join ',') -notmatch 'service install')
    Check 'an upgrade keeps the key' ((Get-Content -LiteralPath (Join-Path $data 'config\agent.key') -TotalCount 1) -eq $key)

    $calls.Clear()
    Invoke-CollectorSetup -Uninstall -InstallDir $install -DataDir $data *>&1 | Out-Null
    Check 'uninstall waits for the service to stop, then removes it and the program' (($calls -join ',') -eq 'service stopwait,service uninstall' -and -not (Test-Path $install))
    Check 'uninstall keeps the key, so a reinstall is the same host' (Test-Path (Join-Path $data 'config\agent.key'))
    Check 'no master address on a first install is an error' (Refuses { Invoke-CollectorSetup -WinSW $fake -InstallDir (Join-Path $work 'i2') -DataDir (Join-Path $work 'd2') })
}
finally {
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}

. $script  # the real functions again

# --- a paste that did not arrive: the console gave one character for a whole token ------------------------------------
$savedToken = $env:PALANTIR_ENROLL_TOKEN
Remove-Item Env:PALANTIR_ENROLL_TOKEN -ErrorAction SilentlyContinue
$full = 'e' * 40
$script:typed = @([string][char]22)
$script:asked = 0
$script:sent = ''
function Read-Host { $script:asked++; ConvertTo-SecureString $script:typed[[Math]::Min($script:asked, $script:typed.Count) - 1] -AsPlainText -Force }
function Fake-Python { $script:sent = @($input) -join ''; $global:LASTEXITCODE = 0; 'pending' }
$problem = ''
try { Register-Host 'Fake-Python' 'C:\agent' 'C:\key' 'http://192.0.2.1:1' '' *>&1 | Out-Null } catch { $problem = "$_" }
Check 'a cut-off token is asked for again, then reported, and never sent' ($asked -eq 3 -and -not $sent -and $problem -match 'did not arrive')

$script:typed = @([string][char]22, "  $full ")
$script:asked = 0
$output = (Register-Host 'Fake-Python' 'C:\agent' 'C:\key' 'http://192.0.2.1:1' '' *>&1 | Out-String)
Check 'a second paste that arrives whole is sent, without its spaces' ($asked -eq 2 -and ($sent | ConvertFrom-Json).enroll_token -ceq $full)
Check 'the token is not shown' (-not $output.Contains($full))
Remove-Item Function:\Read-Host
$env:PALANTIR_ENROLL_TOKEN = $savedToken

# --- the real access lists need an elevated shell (a CI runner has one) -----------------------------------------------
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
if ((New-Object Security.Principal.WindowsPrincipal($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    $folder = Join-Path ([IO.Path]::GetTempPath()) ("palantir-acl-" + [Guid]::NewGuid().ToString('N'))
    try {
        Protect-Folder $folder
        $acl = Get-Acl -LiteralPath $folder
        $who = @($acl.Access | ForEach-Object { $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value } | Sort-Object -Unique)
        Check 'only SYSTEM and Administrators may open a protected folder' (($who -join ',') -eq 'S-1-5-18,S-1-5-32-544' -and $acl.AreAccessRulesProtected)
        Protect-Folder $folder
        Check 'protecting it again is accepted' $true
    }
    finally { Remove-Item -LiteralPath $folder -Recurse -Force -ErrorAction SilentlyContinue }
}
else { Write-Output 'skip  access lists (not an elevated shell)' }

if ($failures) { Write-Output "$failures failed"; exit 1 }
Write-Output 'all passed'
