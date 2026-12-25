<#
  PW Sentinel collector — run by pwsentinel.exe (the service), never on its own.

  Applies the policy it is handed and collects posture / network / app inventory, then prints
  ONE JSON document on stdout. No state, no network, no scheduling: the service owns those.
  The checks are the ones the 1.x PowerShell agent ran; they live in PowerShell because
  that is where Windows exposes them (CIM, Defender, BitLocker, Windows Update, netsh).

    -Policy64 <base64 JSON>          what to keep true (from the last check-in): {"pw_dns":true,...}
    -Mode    enforce|monitor|none    monitor: report what WOULD change, change nothing
    -WithApps                        include the installed-app inventory
    -PendingUpdates                  do the slow online Windows Update search (≤ 3 min)
    -DohSet                          the agent set the browser DoH policies earlier (so an
                                     "off" policy removes them)
    -Revert                          undo the browser DoH policies and exit
    -Vpn up|down                     tailscale up / down, then print the Tailscale state and exit
#>
param(
    [string]$Policy64 = '',
    [string]$Mode = 'enforce',
    [switch]$WithApps,
    [switch]$PendingUpdates,
    [switch]$DohSet,
    [switch]$Revert,
    [ValidateSet('', 'up', 'down')][string]$Vpn = ''
)
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
$TailscaleExe = "$env:ProgramFiles\Tailscale\tailscale.exe"
$Notes = New-Object System.Collections.ArrayList

function Note([string]$m) { [void]$Notes.Add($m) }
function Reg($path, $name) { try { return (Get-ItemProperty -Path $path -Name $name -ErrorAction Stop).$name } catch { return $null } }
function ToEpoch($d) { if ($d) { try { return [int64]([DateTimeOffset]([datetime]$d).ToUniversalTime()).ToUnixTimeSeconds() } catch {} }; return $null }
function Get-Prop($obj, $name, $default) {
    if ($null -eq $obj) { return $default }
    if ($obj.PSObject.Properties[$name] -and $null -ne $obj.$name) { return $obj.$name }
    return $default
}

# ------------------------------------------------------------------ Tailscale / VPN
function Get-Tailscale {
    $r = @{ installed = (Test-Path $TailscaleExe); running = $false; state = 'NotInstalled'; ip = $null; tailnet = $null; corp_dns = $null; control = $null; suffix = $null; version = $null; exit_node = $null; hub_online = $null; hub_relay = $null; peers_online = 0; peers = 0; node = $null }
    if (-not $r.installed) { return $r }
    try {
        $st = & $TailscaleExe status --json 2>$null | Out-String | ConvertFrom-Json
        $r.state = "$($st.BackendState)"
        $r.running = ($st.BackendState -eq 'Running')
        $r.version = "$($st.Version)" -replace '-.*$', ''
        if ($st.Self) {
            if ($st.Self.TailscaleIPs) { $r.ip = @($st.Self.TailscaleIPs | Where-Object { $_ -match '^\d+\.' })[0] }
            $r.node = "$($st.Self.HostName)"
        }
        if ($st.CurrentTailnet) { $r.tailnet = $st.CurrentTailnet.Name }
        $r.suffix = $st.MagicDNSSuffix
        $r.exit_node = $null
        if ($st.Peer) {
            foreach ($pp in $st.Peer.PSObject.Properties) {
                $peer = $pp.Value; $r.peers++
                if ($peer.Online) { $r.peers_online++ }
                if ($peer.ExitNode) { $r.exit_node = "$($peer.HostName)" }
                if ("$($peer.HostName)" -eq 'sentinel-gw') { $r.hub_online = [bool]$peer.Online; $r.hub_relay = "$($peer.Relay)" }
            }
        }
    } catch {}
    try {
        $pr = & $TailscaleExe debug prefs 2>$null | Out-String | ConvertFrom-Json
        $r.corp_dns = [bool]$pr.CorpDNS; $r.control = $pr.ControlURL
    } catch {}
    return $r
}

# ------------------------------------------------------------------ policy
$DohKeys = @(
    @{ Path = 'HKLM:\SOFTWARE\Policies\Google\Chrome';        Name = 'DnsOverHttpsMode'; Value = 'off'; Type = 'String' },
    @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Edge';       Name = 'DnsOverHttpsMode'; Value = 'off'; Type = 'String' },
    @{ Path = 'HKLM:\SOFTWARE\Policies\BraveSoftware\Brave';  Name = 'DnsOverHttpsMode'; Value = 'off'; Type = 'String' },
    @{ Path = 'HKLM:\SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS'; Name = 'Enabled'; Value = 0; Type = 'DWord' },
    @{ Path = 'HKLM:\SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS'; Name = 'Locked';  Value = 1; Type = 'DWord' }
)
function Test-Doh { foreach ($k in $DohKeys) { if ("$(Reg $k.Path $k.Name)" -ne "$($k.Value)") { return $false } }; return $true }
function Undo-Doh { foreach ($k in $DohKeys) { try { Remove-ItemProperty -Path $k.Path -Name $k.Name -ErrorAction Stop } catch {} } }
$script:DohNow = [bool]$DohSet

function Set-Doh([bool]$on, [bool]$live) {
    if (-not $on) {
        if ($script:DohNow) { if ($live) { Undo-Doh; $script:DohNow = $false; return 'off: removed' }; return 'monitor: would remove' }
        return 'off'
    }
    if (Test-Doh) { return 'ok' }
    if (-not $live) { return 'monitor: would apply' }
    try {
        foreach ($k in $DohKeys) {
            if (-not (Test-Path $k.Path)) { New-Item -Path $k.Path -Force | Out-Null }
            New-ItemProperty -Path $k.Path -Name $k.Name -Value $k.Value -PropertyType $k.Type -Force | Out-Null
        }
        $script:DohNow = $true
        return 'applied'
    } catch { return "failed: $($_.Exception.Message)" }
}
function Set-PwDns([bool]$on, $ts, [bool]$live) {
    if (-not $on) { return 'off' }
    if (-not (Test-Path $TailscaleExe)) { return 'failed: Tailscale not installed' }
    if ($ts.corp_dns -eq $true) { return 'ok' }
    if (-not $live) { return 'monitor: would apply' }
    try { & $TailscaleExe set --accept-dns=true 2>&1 | Out-Null; if ((Get-Tailscale).corp_dns) { return 'applied' } else { return 'failed: tailscale set refused' } }
    catch { return "failed: $($_.Exception.Message)" }
}
function Set-Firewall([bool]$on, [bool]$live) {
    if (-not $on) { return 'off' }
    try {
        $off = @(Get-NetFirewallProfile -ErrorAction Stop | Where-Object { -not $_.Enabled })
        if ($off.Count -eq 0) { return 'ok' }
        if (-not $live) { return 'monitor: would apply' }
        Set-NetFirewallProfile -Profile Domain, Private, Public -Enabled True -ErrorAction Stop
        return 'applied'
    } catch { return "failed: $($_.Exception.Message)" }
}
function Get-Av {
    $r = @{ names = @(); active = @(); defender = $null }
    try {
        foreach ($p in Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction Stop) {
            $r.names += $p.displayName
            if ((([int]$p.productState -shr 12) -band 0xF) -eq 1) { $r.active += $p.displayName }
        }
    } catch {}
    try { $r.defender = Get-MpComputerStatus -ErrorAction Stop } catch {}
    return $r
}
function Set-Defender([bool]$on, $av, [bool]$live) {
    if (-not $on) { return 'off' }
    $others = @($av.active | Where-Object { $_ -notmatch 'Defender' })
    if ($others.Count -gt 0) { return "ok: $($others[0]) is the active antivirus" }
    $d = $av.defender
    if (-not $d) { return 'failed: Defender status unavailable' }
    if ($d.RealTimeProtectionEnabled) { return 'ok' }
    if (-not $live) { return 'monitor: would apply' }
    try {
        Set-MpPreference -DisableRealtimeMonitoring $false -ErrorAction Stop
        Start-Sleep -Seconds 2
        if ((Get-MpComputerStatus).RealTimeProtectionEnabled) { return 'applied' } else { return 'failed: still off (tamper protection or policy?)' }
    } catch { return "failed: $($_.Exception.Message)" }
}

# ------------------------------------------------------------------ collectors
function Get-DeviceInfo {
    $cs = $null; $os = $null
    try { $cs = Get-CimInstance Win32_ComputerSystem } catch {}
    try { $os = Get-CimInstance Win32_OperatingSystem } catch {}
    $cv = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $disp = Reg $cv 'DisplayVersion'; $ubr = Reg $cv 'UBR'
    $d = [ordered]@{
        hostname = $env:COMPUTERNAME
        platform = 'windows'
        model    = (("{0} {1}" -f $cs.Manufacturer, $cs.Model) -replace '\s+', ' ').Trim()
        os_ver   = ("{0} {1} ({2}.{3})" -f ($os.Caption -replace '^Microsoft ', ''), $disp, $os.BuildNumber, $ubr) -replace '\s+', ' '
        arch     = $env:PROCESSOR_ARCHITECTURE
        uptime_s = $null
    }
    if ($os -and $os.LastBootUpTime) { $d.uptime_s = [int64]((Get-Date) - $os.LastBootUpTime).TotalSeconds }
    try {
        $b = Get-CimInstance Win32_Battery -ErrorAction Stop | Select-Object -First 1
        if ($b) { $d.battery = [int]$b.EstimatedChargeRemaining; $d.charging = ($b.BatteryStatus -in 2, 6, 7, 8, 9) }
    } catch {}
    return $d
}
function Get-UpdateInfo {
    $r = @{}
    try {
        $s = New-Object -ComObject Microsoft.Update.Session
        $h = $s.CreateUpdateSearcher()
        $n = $h.GetTotalHistoryCount()
        if ($n -gt 0) {
            $last = $h.QueryHistory(0, [Math]::Min($n, 60)) | Where-Object { $_.ResultCode -eq 2 -and $_.Operation -eq 1 } | Sort-Object Date -Descending | Select-Object -First 1
            if ($last) { $r.last_update_d = [int]((Get-Date) - $last.Date).TotalDays }
        }
    } catch {}
    if ($PendingUpdates) {
        $job = Start-Job -ScriptBlock {
            $s = New-Object -ComObject Microsoft.Update.Session
            $res = $s.CreateUpdateSearcher().Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
            $res.Updates.Count
        }
        if (Wait-Job $job -Timeout 180) { try { $r.updates_pending = [int](Receive-Job $job -ErrorAction Stop) } catch {} }
        else { Note 'pending-updates search timed out' }
        Remove-Job $job -Force -ErrorAction SilentlyContinue
    }
    return $r
}
function Get-Posture($av, $ts) {
    $p = [ordered]@{}
    if ($av.active.Count) { $p.av = ($av.active -join ', ') } elseif ($av.names.Count) { $p.av = $false }
    $d = $av.defender
    if ($d -and ("$($d.AMRunningMode)" -eq 'Normal' -or -not $d.AMRunningMode)) {
        $p.defender_rt = [bool]$d.RealTimeProtectionEnabled
        $p.av_sig_age_d = [int]$d.AntivirusSignatureAge
        $p.tamper = [bool]$d.IsTamperProtected
    }
    try { $p.firewall = (@(Get-NetFirewallProfile -ErrorAction Stop | Where-Object { -not $_.Enabled }).Count -eq 0) } catch {}
    try {
        $bl = Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop
        $p.bitlocker = ("$($bl.ProtectionStatus)" -eq 'On')
    } catch {
        try {   # Home editions: device encryption, via the shell property (1 = on)
            $v = (New-Object -ComObject Shell.Application).NameSpace("$env:SystemDrive\").Self.ExtendedProperty('System.Volume.BitLockerProtection')
            if ($null -ne $v) { $p.bitlocker = ($v -eq 1 -or $v -eq 3 -or $v -eq 5) }
        } catch {}
    }
    try { $p.secure_boot = [bool](Confirm-SecureBootUEFI -ErrorAction Stop) } catch {}
    try { $t = Get-Tpm -ErrorAction Stop; $p.tpm = [bool]$t.TpmReady } catch {}
    $lua = Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'EnableLUA'
    if ($null -ne $lua) { $p.uac = ($lua -eq 1) }
    try { $p.smb1 = [bool](Get-SmbServerConfiguration -ErrorAction Stop).EnableSMB1Protocol } catch {}
    $deny = Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections'
    if ($null -ne $deny) { $p.rdp = ($deny -eq 0) }
    foreach ($k in (Get-UpdateInfo).GetEnumerator()) { $p[$k.Key] = $k.Value }
    $p.reboot_pending = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') -or
                        (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending')
    $p.pw_dns = [bool]($ts.running -and $ts.corp_dns)
    $p.doh_policy = Test-Doh
    try { $p.admins = @(([ADSI]'WinNT://./Administrators,group').psbase.Invoke('Members')).Count } catch {}
    try { $g = Get-LocalUser -ErrorAction Stop | Where-Object { $_.SID -like '*-501' }; if ($g) { $p.guest = [bool]$g.Enabled } } catch {}
    $p.autologon = ("$(Reg 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' 'AutoAdminLogon')" -eq '1')
    try {
        $names = @{}; Get-Process | ForEach-Object { $names[$_.Id] = $_.ProcessName }
        $p.listening = @(Get-NetTCPConnection -State Listen -ErrorAction Stop |
            Where-Object { $_.LocalAddress -notin '127.0.0.1', '::1' -and $_.LocalAddress -notlike '100.*' -and $_.LocalAddress -notlike 'fd7a:*' } |
            ForEach-Object { '{0}/{1}' -f $_.LocalPort, $names[[int]$_.OwningProcess] } | Sort-Object -Unique | Select-Object -First 25)
    } catch {}
    return $p
}
function Get-Net($ts) {
    $n = [ordered]@{ hostname = $env:COMPUTERNAME; type = 'ethernet' }
    try {
        $n.ips = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction Stop |
            Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' -and $_.IPAddress -notlike '100.*' } |
            ForEach-Object { $_.IPAddress } | Select-Object -First 6)
    } catch {}
    try {
        $w = netsh wlan show interfaces 2>$null | Out-String
        if ($w -match '(?m)^\s*State\s*:\s*connected') {
            $n.type = 'wifi'
            if ($w -match '(?m)^\s*SSID\s*:\s*(.+)$') { $n.ssid = $Matches[1].Trim() }
        }
    } catch {}
    $n.vpn_up = [bool]$ts.running
    if ($ts.tailnet) { $n.tailnet = $ts.tailnet }
    if ($ts.control) { $n.control = $ts.control }
    return $n
}
function Get-Apps {
    $seen = @{}; $out = New-Object System.Collections.ArrayList
    $roots = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*')
    try { foreach ($u in Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction Stop) { if ($u.PSChildName -match '^S-1-5-21-[\d-]+$') { $roots += "Registry::HKEY_USERS\$($u.PSChildName)\Software\Microsoft\Windows\CurrentVersion\Uninstall\*" } } } catch {}
    foreach ($r in $roots) {
        foreach ($a in Get-ItemProperty $r -ErrorAction SilentlyContinue) {
            if (-not $a.DisplayName -or $a.ParentKeyName) { continue }
            $pkg = ($a.DisplayName.ToLower() -replace '[^a-z0-9.]+', '.').Trim('.')
            if ($pkg.Length -gt 120) { $pkg = $pkg.Substring(0, 120) }
            if (-not $pkg -or $seen[$pkg]) { continue }
            $seen[$pkg] = 1
            $first = $null
            if ("$($a.InstallDate)" -match '^(\d{4})(\d{2})(\d{2})$') { $first = ToEpoch ("{0}-{1}-{2}" -f $Matches[1], $Matches[2], $Matches[3]) }
            $inst = 'win:exe'; if ($a.WindowsInstaller -eq 1) { $inst = 'win:msi' }
            [void]$out.Add(@{ pkg = $pkg; label = "$($a.DisplayName)"; ver = "$($a.DisplayVersion)"; inst = $inst; sys = [bool]($a.SystemComponent -eq 1); first = $first; pub = "$($a.Publisher)" })
        }
    }
    try {
        foreach ($x in Get-AppxPackage -AllUsers -ErrorAction Stop | Where-Object { -not $_.IsFramework -and $_.SignatureKind -eq 'Store' }) {
            $pkg = ($x.Name.ToLower() -replace '[^a-z0-9.]+', '.').Trim('.')
            if (-not $pkg -or $seen[$pkg]) { continue }
            $seen[$pkg] = 1
            [void]$out.Add(@{ pkg = $pkg; label = $x.Name; ver = "$($x.Version)"; inst = 'win:store'; sys = $false })
        }
    } catch {}
    return , $out
}

# ------------------------------------------------------------------ main
if ($Revert) { Undo-Doh; Write-Output '{"ok":true,"doh_set":false}'; exit 0 }
if ($Vpn) {
    # reconnect / disconnect the VPN (tailscale up|down) — asked for from the window or tray
    if (-not (Test-Path $TailscaleExe)) { Write-Output '{"ok":false,"err":"Tailscale is not installed"}'; exit 0 }
    $out = ''
    try { $out = (& $TailscaleExe $Vpn 2>&1 | Out-String).Trim() } catch { $out = $_.Exception.Message }
    Start-Sleep -Seconds 2
    $ts = Get-Tailscale
    $ok = if ($Vpn -eq 'up') { $ts.running } else { -not $ts.running }
    Write-Output (@{ ok = $ok; out = $out; ts = $ts } | ConvertTo-Json -Depth 4 -Compress)
    exit 0
}

$policy = $null
if ($Policy64) { try { $policy = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($Policy64)) | ConvertFrom-Json } catch { Note "bad policy: $($_.Exception.Message)" } }
$live = ($Mode -eq 'enforce')
$ts = Get-Tailscale
$av = Get-Av

$pstate = [ordered]@{}
if ($Mode -ne 'none') {
    $pstate.pw_dns      = Set-PwDns ([bool](Get-Prop $policy 'pw_dns' $true)) $ts $live
    $pstate.doh_off     = Set-Doh ([bool](Get-Prop $policy 'doh_off' $true)) $live
    $pstate.firewall    = Set-Firewall ([bool](Get-Prop $policy 'firewall' $true)) $live
    $pstate.defender_rt = Set-Defender ([bool](Get-Prop $policy 'defender_rt' $true)) $av $live
    if ($pstate.pw_dns -eq 'applied') { $ts = Get-Tailscale }
    if ($pstate.defender_rt -eq 'applied') { $av = Get-Av }
}

$out = [ordered]@{
    ok           = $true
    ts           = $ts
    device       = Get-DeviceInfo
    posture      = Get-Posture $av $ts
    net          = Get-Net $ts
    policy_state = $pstate
    doh_set      = $script:DohNow
    notes        = $Notes
}
if ($WithApps) { $out.apps = Get-Apps }
Write-Output ($out | ConvertTo-Json -Depth 6 -Compress)
