<#
.SYNOPSIS
  Install (or remove) the PW Sentinel agent on a Windows PC, laptop or tablet on the VPN.

.DESCRIPTION
  The agent is pwsentinel.exe (a Windows service + tray icon). This script only fetches the
  build for this machine's CPU (x64 or ARM64) from the server over the VPN, checks it
  (gateway inside the VPN ranges; Ed25519 signature, or, where unsigned updates are allowed, the sha256 the
  gateway advertises), and runs "pwsentinel install". From an elevated PowerShell (it asks for
  elevation itself if needed):

    .\Install-PWSentinelAgent.ps1               install / upgrade, then report once
    .\Install-PWSentinelAgent.ps1 -Uninstall    remove the service, tray and files, undo browser policies

  Over the VPN without copying files first (elevated prompt):

    iwr http://sentinel-gw:8787/agent/install.ps1 -UseBasicParsing | iex

  With the exes next to this script (an offline copy), they are used instead of downloading.

  -AllowUnsignedUpdates on|off   default off; on = accept a build with no .sig (or
                                 while $UpdatePublicKey below is empty) on the sha256 alone.
                                 Given explicitly, it is also handed to "pwsentinel install"
                                 (agent 2.2.5+) for the service's own self-updates.
  -VpnRanges "CIDR CIDR"         the gateway must resolve inside these (default the
                                 the VPN control server/Tailscale ranges); also handed on when given.

  Needs: Windows 10/11 (x64 or ARM64), the Tailscale app signed in to the VPN
  (vpn.example.com). The machine's card appears on the Sentinel Devices page after the
  first report; its Policy panel decides what the agent enforces.
#>
param([switch]$Uninstall, [string]$Gateway = 'http://sentinel-gw:8787',
    [ValidateSet('on', 'off')][string]$AllowUnsignedUpdates = 'off',
    [string]$VpnRanges = '100.64.0.0/10 fd7a:115c:a1e0::/48')

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$Dest = "$env:ProgramFiles\PW Sentinel"

# the key agent builds are signed with, the
# same one-line base64 Ed25519 public key as go/internal/agent/pubkey.go (format:
# go/internal/updsig). Your fleet key goes here (this release ships it blank); a build
# that isn't signed with it gets in only with -AllowUnsignedUpdates on.
$UpdatePublicKey = ''

$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) {
    if (-not $PSCommandPath) { throw 'Run this from an elevated (Administrator) PowerShell.' }
    $a = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"", '-Gateway', $Gateway)
    # only what was given: "pwsentinel install" before 2.2.5 does not know these flags
    if ($PSBoundParameters.ContainsKey('AllowUnsignedUpdates')) { $a += @('-AllowUnsignedUpdates', $AllowUnsignedUpdates) }
    if ($PSBoundParameters.ContainsKey('VpnRanges')) { $a += @('-VpnRanges', "`"$VpnRanges`"") }
    if ($Uninstall) { $a += '-Uninstall' }
    Start-Process powershell.exe -Verb RunAs -ArgumentList $a -Wait
    exit
}

function Say($m) { Write-Host "[PW Sentinel] $m" }

# ---- update trust -----------------------
# The same rules as the agent's own self-update (go/internal/agent/trust.go):
#   - the gateway host is (or resolves only to) addresses inside -VpnRanges, else stop;
#   - the sha256 the gateway's version reply gives must match (no X-Agent-Sha256 header: a
#     hash from the same response as the file proves nothing);
#   - $UpdatePublicKey set and a .sig beside the build: the signature must verify;
#   - no .sig, or no key yet: only -AllowUnsignedUpdates on plus a matching sha256.
# That sha256 comes from the same gateway as the file, so it only catches a broken download:
# until a key is set and -AllowUnsignedUpdates is off, the install trusts the gateway fully
# (a gateway that 404s the .sig falls back to the unsigned path).

function Test-InRange([System.Net.IPAddress]$Ip, [string]$Cidr) {
    $net, $len = $Cidr.Split('/')
    $n = $null
    if (-not [System.Net.IPAddress]::TryParse($net, [ref]$n) -or $len -notmatch '^\d+$') { throw "VPN range '$Cidr' is not a CIDR" }
    if ($Ip.IsIPv4MappedToIPv6) { $Ip = $Ip.MapToIPv4() }
    if ($Ip.AddressFamily -ne $n.AddressFamily) { return $false }
    $a = $Ip.GetAddressBytes(); $b = $n.GetAddressBytes(); $bits = [int]$len
    if ($bits -gt $a.Length * 8) { throw "VPN range '$Cidr' is not a CIDR" }
    for ($i = 0; $bits -gt 0; $i++) {
        $m = if ($bits -ge 8) { 255 } else { (255 -shl (8 - $bits)) -band 255 }
        if (($a[$i] -band $m) -ne ($b[$i] -band $m)) { return $false }
        $bits -= 8
    }
    return $true
}

function Assert-GatewayInVpn([string]$Url) {
    $h = ([uri]$Url).DnsSafeHost
    if (-not $h) { throw "gateway $Url has no host" }
    $ip = $null
    if ([System.Net.IPAddress]::TryParse($h, [ref]$ip)) { $addrs = @($ip) }
    else {
        try { $addrs = @([System.Net.Dns]::GetHostAddresses($h)) } catch { $addrs = @() }
    }
    if ($addrs.Count -eq 0) { throw "refusing gateway ${h}: it does not resolve" }
    $ranges = @($VpnRanges -split '[\s,]+' | Where-Object { $_ })
    if ($ranges.Count -eq 0) { throw 'no VPN ranges given' }
    foreach ($addr in $addrs) {
        if (-not @($ranges | Where-Object { Test-InRange $addr $_ }).Count) {
            throw "refusing gateway ${h}: $addr is outside the VPN ranges ($($ranges -join ' '))"
        }
    }
}

# Ed25519 verification (RFC 8032, section 5.1.7). Windows PowerShell 5.1 / .NET Framework has no
# Ed25519, so this small verifier is compiled on first use; it only runs once $UpdatePublicKey is
# set. It checks [S]B = R + [k]A by recomputing R, like Go's crypto/ed25519 (S must be < L).
$Ed25519Source = @'
using System;
using System.Numerics;
using System.Security.Cryptography;

public static class PWSentinelEd25519 {
    static readonly BigInteger P = BigInteger.Pow(2, 255) - 19;
    static readonly BigInteger L = BigInteger.Pow(2, 252) + BigInteger.Parse("27742317777372353535851937790883648493");
    static readonly BigInteger D = Mod(-121665 * Inv(121666));
    static readonly BigInteger SqrtM1 = BigInteger.ModPow(2, (P - 1) / 4, P);
    static readonly BigInteger[] B = Decode(Le32(Mod(4 * Inv(5))));

    static BigInteger Mod(BigInteger a) { a %= P; return a.Sign < 0 ? a + P : a; }
    static BigInteger Inv(BigInteger a) { return BigInteger.ModPow(Mod(a), P - 2, P); }
    static BigInteger FromLe(byte[] b, int off, int len) {
        byte[] t = new byte[len + 1];            // the extra 0 byte keeps it positive
        Array.Copy(b, off, t, 0, len);
        return new BigInteger(t);
    }
    static byte[] Le32(BigInteger v) {
        byte[] raw = v.ToByteArray(), o = new byte[32];
        Array.Copy(raw, o, Math.Min(raw.Length, 32));
        return o;
    }
    // points in extended coordinates {X, Y, Z, T}; one formula for add and double
    static BigInteger[] Add(BigInteger[] p, BigInteger[] q) {
        BigInteger a = Mod((p[1] - p[0]) * (q[1] - q[0])), b = Mod((p[1] + p[0]) * (q[1] + q[0]));
        BigInteger c = Mod(2 * p[3] * q[3] * D), d = Mod(2 * p[2] * q[2]);
        BigInteger e = b - a, f = d - c, g = d + c, h = b + a;
        return new BigInteger[] { Mod(e * f), Mod(g * h), Mod(f * g), Mod(e * h) };
    }
    static BigInteger[] Mul(BigInteger s, BigInteger[] p) {
        BigInteger[] q = { BigInteger.Zero, BigInteger.One, BigInteger.One, BigInteger.Zero };
        while (s > 0) { if (!s.IsEven) q = Add(q, p); p = Add(p, p); s >>= 1; }
        return q;
    }
    static BigInteger[] Decode(byte[] s) {
        byte[] b = (byte[])s.Clone();
        int sign = b[31] >> 7; b[31] &= 0x7F;
        BigInteger y = FromLe(b, 0, 32);
        if (y >= P) return null;
        BigInteger u = Mod(y * y - 1), v = Mod(D * y * y + 1);
        BigInteger x = Mod(u * BigInteger.ModPow(v, 3, P) * BigInteger.ModPow(Mod(u * BigInteger.ModPow(v, 7, P)), (P - 5) / 8, P));
        BigInteger vx2 = Mod(v * x * x);
        if (vx2 != u) { if (vx2 == Mod(-u)) x = Mod(x * SqrtM1); else return null; }
        if (x.IsZero && sign == 1) return null;
        if ((x.IsEven ? 0 : 1) != sign) x = P - x;
        return new BigInteger[] { x, y, BigInteger.One, Mod(x * y) };
    }
    static byte[] Encode(BigInteger[] p) {
        BigInteger zi = Inv(p[2]);
        byte[] o = Le32(Mod(p[1] * zi));
        if (!Mod(p[0] * zi).IsEven) o[31] |= 0x80;
        return o;
    }
    public static bool Verify(byte[] pub, byte[] msg, byte[] sig) {
        if (pub == null || pub.Length != 32 || sig == null || sig.Length != 64 || msg == null) return false;
        BigInteger[] A = Decode(pub);
        if (A == null) return false;
        BigInteger S = FromLe(sig, 32, 32);
        if (S >= L) return false;
        byte[] h;
        using (SHA512 sha = SHA512.Create()) {
            sha.TransformBlock(sig, 0, 32, null, 0);   // R
            sha.TransformBlock(pub, 0, 32, null, 0);   // A
            sha.TransformFinalBlock(msg, 0, msg.Length);
            h = sha.Hash;
        }
        BigInteger k = FromLe(h, 0, 64) % L;
        BigInteger[] negA = { Mod(-A[0]), A[1], A[2], Mod(-A[3]) };
        byte[] r = Encode(Add(Mul(S, B), Mul(k, negA)));
        for (int i = 0; i < 32; i++) if (r[i] != sig[i]) return false;
        return true;
    }
}
'@

function Test-BuildSignature([string]$Path, [string]$SigText) {
    if (-not ('PWSentinelEd25519' -as [type])) {
        if ($PSVersionTable.PSEdition -eq 'Core') { Add-Type -TypeDefinition $Ed25519Source }
        else { Add-Type -TypeDefinition $Ed25519Source -ReferencedAssemblies System.Numerics }
    }
    try { $pub = [Convert]::FromBase64String(($UpdatePublicKey -replace '\s', '')) } catch { $pub = $null }
    if (-not $pub -or $pub.Length -ne 32) { throw 'the update key in this script ($UpdatePublicKey) is not base64 of 32 bytes' }
    try { $sig = [Convert]::FromBase64String(($SigText -replace '\s', '')) } catch { return $false }
    return [PWSentinelEd25519]::Verify($pub, [IO.File]::ReadAllBytes($Path), $sig)
}

# the .sig beside a build: its text, '' when the gateway has none (404), an error otherwise
function Get-BuildSignature([string]$Url) {
    try { $c = (Invoke-WebRequest -Uri $Url -UseBasicParsing -TimeoutSec 30).Content }
    catch {
        $r = $_.Exception.Response
        if ($r -and [int]$r.StatusCode -eq 404) { return '' }
        throw "could not fetch ${Url}: $($_.Exception.Message)"
    }
    if ($c -is [byte[]]) { $c = [Text.Encoding]::ASCII.GetString($c) }
    return [string]$c
}

# returns how the build was trusted, or throws why not
function Assert-Build([string]$Path, [string]$Want, [string]$SigText) {
    $name = Split-Path $Path -Leaf
    $got = (Get-FileHash $Path -Algorithm SHA256).Hash.ToLower()
    if ($Want -and $got -ne $Want.ToLower()) { throw "${name}: download corrupted (sha256 mismatch)" }
    if ($UpdatePublicKey -and $SigText) {
        if (Test-BuildSignature $Path $SigText) { return 'signed' }
        throw "${name}: signature does not verify"
    }
    if ($AllowUnsignedUpdates -ne 'on') { throw "${name}: unsigned build refused (allow_unsigned_updates is off)" }
    if (-not $Want) { throw "${name}: unsigned build refused: the gateway's version reply has no sha256" }
    return 'unsigned (allow_unsigned_updates on, sha256 from the version reply)'
}

if ($Uninstall) {
    if (Test-Path "$Dest\pwsentinel.exe") { & "$Dest\pwsentinel.exe" uninstall }
    else {
        # a 1.x (script-only) install
        if (Test-Path "$Dest\PWSentinelAgent.ps1") { & powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$Dest\PWSentinelAgent.ps1" -Revert }
        Unregister-ScheduledTask -TaskName 'PW Sentinel Agent' -TaskPath '\PW Sentinel\' -Confirm:$false -ErrorAction SilentlyContinue
        Remove-Item $Dest -Recurse -Force -ErrorAction SilentlyContinue
        Remove-Item (Join-Path $env:ProgramData 'PWSentinel') -Recurse -Force -ErrorAction SilentlyContinue
        Say 'removed. (The device card stays on the Sentinel Devices page until you forget it there.)'
    }
    exit
}

# which build: amd64 or arm64 (PROCESSOR_ARCHITEW6432 when this PowerShell is 32-bit on a 64-bit OS)
$cpu = "$env:PROCESSOR_ARCHITEW6432$env:PROCESSOR_ARCHITECTURE"
$arch = switch -Regex ($cpu) { 'ARM64' { 'arm64' } 'AMD64' { 'amd64' } default { throw "unsupported CPU architecture '$cpu' (need x64 or ARM64)" } }

$stage = Join-Path $env:TEMP 'pwsentinel-install'
New-Item -ItemType Directory -Path $stage -Force | Out-Null
$here = if ($PSCommandPath) { Split-Path $PSCommandPath } else { '' }
$files = @('pwsentinel.exe', 'pwsentinel-tray.exe')

$local = $here -and (Test-Path (Join-Path $here "win\$arch\pwsentinel.exe"))
if ($local) {
    foreach ($f in $files) { Copy-Item (Join-Path $here "win\$arch\$f") (Join-Path $stage $f) -Force }
    Say "agent ($arch) from $here\win\$arch"
} else {
    Assert-GatewayInVpn $Gateway
    $want = $null
    try { $want = Invoke-RestMethod -Uri "$Gateway/agent/version?os=windows&arch=$arch" -UseBasicParsing -TimeoutSec 30 } catch {}
    if (-not $want -or $want.ver -eq '0') { throw "the server has no $arch build of pwsentinel.exe yet (copy the exes from agents/windows/go/dist to the gateway)" }
    foreach ($f in $files) {
        $out = Join-Path $stage $f
        $url = "$Gateway/agent/win/$arch/$f"
        Invoke-WebRequest -Uri $url -OutFile $out -UseBasicParsing -TimeoutSec 120
        $exp = if ($f -eq 'pwsentinel.exe') { "$($want.sha256)" } else { "$($want.tray_sha256)" }
        try { $how = Assert-Build $out $exp (Get-BuildSignature "$url.sig") }
        catch { Remove-Item $stage -Recurse -Force -ErrorAction SilentlyContinue; throw }
        Say "${f}: $how"
    }
    Say "agent $($want.ver) ($arch) downloaded from $Gateway"
}

$args = @('install')
if ($Gateway -ne 'http://sentinel-gw:8787') { $args += @('-gateway', $Gateway) }
if ($PSBoundParameters.ContainsKey('AllowUnsignedUpdates')) { $args += @('-allow-unsigned-updates', $AllowUnsignedUpdates) }
if ($PSBoundParameters.ContainsKey('VpnRanges')) { $args += @('-vpn-ranges', $VpnRanges) }
& (Join-Path $stage 'pwsentinel.exe') @args
$code = $LASTEXITCODE
Remove-Item $stage -Recurse -Force -ErrorAction SilentlyContinue
if ($code -ne 0) { throw "pwsentinel install exited with $code" }
Say "done. 'pwsentinel status' shows what the service is doing; the tray icon does too."
