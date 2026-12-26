# SPDX-License-Identifier: MPL-2.0
<#
.SYNOPSIS
  Read-only setup check for WCOS QEMU runs on the Windows mini PC.
.DESCRIPTION
  Checks that qemu-system-x86_64.exe exists and prints its version, that "-accel help" lists whpx,
  whether the Windows Hypervisor Platform looks available (read-only CIM query), free space on C:,
  and whether the bundle and zstd.exe are present. Writes nothing, needs no admin rights, and does
  not start a VM.
.PARAMETER Qemu  qemu-system-x86_64.exe (default C:\Program Files\qemu\qemu-system-x86_64.exe)
.OUTPUTS
  Final line: WCOS-SETUP: qemu=<ok|missing> whpx=<listed|not-listed|unknown> free_gb=<n>
  Exit code: 0 = QEMU found (whpx may still be not listed); 2 = QEMU not found.
#>
[CmdletBinding()]
param(
  [string]$Qemu = 'C:\Program Files\qemu\qemu-system-x86_64.exe'
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Continue'
function Out-Line([string]$s) { [Console]::Out.WriteLine($s) }

$qemuState = 'missing'; $whpx = 'unknown'
if (Test-Path -LiteralPath $Qemu) {
  $qemuState = 'ok'
  Out-Line "setup-check: QEMU found at $Qemu"
  try {
    $v = & $Qemu --version 2>&1 | ForEach-Object { "$_" }
    foreach ($l in $v) { Out-Line "  $l" }
  } catch { Out-Line "setup-check: could not run --version: $($_.Exception.Message)" }
  try {
    $a = & $Qemu -accel help 2>&1 | ForEach-Object { "$_" }
    Out-Line "setup-check: -accel help -> $($a -join ', ')"
    if ($a -match 'whpx') { $whpx = 'listed' } else { $whpx = 'not-listed' }
  } catch { Out-Line "setup-check: could not run -accel help: $($_.Exception.Message)" }
} else {
  Out-Line "setup-check: QEMU NOT found at $Qemu"
}
Out-Line "setup-check: whpx $whpx"

try {
  $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
  Out-Line "setup-check: HypervisorPresent=$($cs.HypervisorPresent)"
} catch { Out-Line "setup-check: HypervisorPresent unknown ($($_.Exception.Message))" }
try {
  $f = Get-WindowsOptionalFeature -Online -FeatureName HypervisorPlatform -ErrorAction Stop
  Out-Line "setup-check: Windows Hypervisor Platform feature state=$($f.State)"
} catch { Out-Line 'setup-check: Windows Hypervisor Platform feature state unknown (query may need admin; skipped)' }

$freeGb = -1
try {
  $d = Get-PSDrive -Name C -ErrorAction Stop
  $freeGb = [math]::Round($d.Free / 1GB, 1)
  Out-Line "setup-check: C: free $freeGb GB (bundle needs about 10 GB: ~1 GB compressed + ~8.1 GB unpacked rootfs + logs)"
} catch { Out-Line "setup-check: could not read free space on C:" }

$bundle = 'C:\WCOS-VM\bundle'
if (Test-Path -LiteralPath $bundle) {
  Out-Line "setup-check: bundle folder present: $((Get-ChildItem -LiteralPath $bundle | ForEach-Object { $_.Name }) -join ', ')"
} else { Out-Line "setup-check: bundle folder $bundle not present yet" }
$z = @('C:\WCOS-VM\tools\zstd.exe', (Join-Path $bundle 'zstd.exe')) | Where-Object { Test-Path -LiteralPath $_ }
$tarV = ''
try { $tarV = (& "$env:SystemRoot\System32\tar.exe" --version 2>&1 | ForEach-Object { "$_" }) -join ' ' } catch { }
Out-Line "setup-check: zstd.exe $(if ($z) { 'found: ' + ($z -join ', ') } else { 'not found (needed to unpack rootfs-wine.ext4.zst)' })"
Out-Line "setup-check: $tarV"
Out-Line "setup-check: PowerShell $($PSVersionTable.PSVersion)"

Out-Line "WCOS-SETUP: qemu=$qemuState whpx=$whpx free_gb=$freeGb"
if ($qemuState -eq 'ok') { exit 0 } else { exit 2 }
