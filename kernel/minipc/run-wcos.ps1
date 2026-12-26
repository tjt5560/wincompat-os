# SPDX-License-Identifier: MPL-2.0
<#
.SYNOPSIS
  Run the WCOS boot test or Wine boot test in QEMU on Windows (the test mini PC), with WHPX or TCG.
.DESCRIPTION
  Windows port of kernel/boot/boot-test.sh and kernel/boot/wine-boot-test.sh. Works only inside
  C:\WCOS-VM\ (bundle in C:\WCOS-VM\bundle, logs and results in C:\WCOS-VM\logs). Needs no admin
  rights. Does not read or change environment variables or other local services, and writes nothing outside
  C:\WCOS-VM\.

  The box scripts run (kernel/boot/run-qemu.sh, wine-boot-test.sh):
    boot: qemu-system-x86_64 -machine q35,accel=<A> -cpu max -smp 4 -m 512M -nographic -no-reboot
          -kernel bzImage-wcos -initrd initramfs.cpio.gz -append "console=ttyS0 panic=-1 loglevel=4"
    wine: qemu-system-x86_64 -machine q35,accel=<A> -cpu max -smp 4 -m 3G -nographic -no-reboot -snapshot
          -kernel bzImage-wcos -drive file=rootfs-wine.ext4,format=raw,if=virtio
          -drive file=results.tar,format=raw,if=virtio,snapshot=off
          -append "console=ttyS0 root=/dev/vda rw rootfstype=ext4 init=/sbin/wcos-guest-init panic=-1 loglevel=4"
  This script uses the same options, with these differences:
    - accel is whpx or tcg (the box uses kvm or tcg); written as "-machine q35 -accel <A>".
    - -cpu host for whpx (then qemu64 if host is rejected); -cpu max for tcg, as on the box.
    - "-display none -serial file:<log> -monitor none" instead of -nographic, so the serial console
      lands in a log file. The guest sees the same ttyS0 console.
.PARAMETER Test        boot | wine
.PARAMETER Accel       auto (default: try whpx, fall back to tcg if WHPX fails to initialize) | whpx | tcg
.PARAMETER Cpu         optional CPU model override (default: host for whpx, max for tcg)
.PARAMETER Smp         vCPUs (default 4)
.PARAMETER Mem         guest RAM, e.g. 512M or 3G (default: 512M for boot, 3G for wine)
.PARAMETER TimeoutSec  seconds before QEMU is killed (default: 300 for boot, 3000 for wine)
.PARAMETER Qemu        qemu-system-x86_64.exe (default C:\Program Files\qemu\qemu-system-x86_64.exe)
.PARAMETER Zstd        optional zstd.exe path, used only if rootfs-wine.ext4 is not unpacked yet
.PARAMETER SkipHash    skip the SHA-256 check (not recommended)
.OUTPUTS
  Stdout contract for automation (see README.md):
    - every guest serial console line, unchanged (trailing CR removed), so markers such as
      "WCOS-INIT: ...", "WCOS-GUEST: ...", "WCOS-WINE: ..." appear exactly as the guest printed them;
    - the same summary lines as the box scripts ("boot-test: N passed, M failed" or
      "wine-boot-test: N passed, M failed (Ss)");
    - exactly one final line:  WCOS-RUN: test=<boot|wine> accel=<whpx|tcg> exit=<code> secs=<int>
  Progress/diagnostic lines are prefixed "run-wcos:".
  Exit codes: 0 = pass; 1 = marker check failed; 2 = setup error (QEMU missing, bundle missing,
  SHA-256 mismatch, rootfs missing or not decompressable); 3 = QEMU timed out and was killed;
  4 = QEMU failed to start or the accelerator/CPU could not be initialized.
  Logs: C:\WCOS-VM\logs\<test>-<stamp>.log (serial + QEMU stderr), the serial-only
  <test>-<stamp>-<accel>-<cpu>.serial.log, and a copy at C:\WCOS-VM\logs\<test>-latest.log.
  Kernel copies these back to kernel/minipc/work/results/ on the box.
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory = $true)][ValidateSet('boot', 'wine')][string]$Test,
  [ValidateSet('auto', 'whpx', 'tcg')][string]$Accel = 'auto',
  [string]$Cpu = '',
  [int]$Smp = 4,
  [string]$Mem = '',
  [int]$TimeoutSec = 0,
  [string]$Qemu = 'C:\Program Files\qemu\qemu-system-x86_64.exe',
  [string]$Zstd = '',
  [switch]$SkipHash
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$Base      = 'C:\WCOS-VM'
$BundleDir = Join-Path $Base 'bundle'
$LogDir    = Join-Path $Base 'logs'
$DQ = [string][char]34

$script:wall0 = Get-Date
$script:usedAccel = ''
function Out-Line([string]$s) { [Console]::Out.WriteLine($s) }
function Info([string]$s) { [Console]::Out.WriteLine("run-wcos: $s") }
function Finish([int]$code) {
  $secs = [int][math]::Round(((Get-Date) - $script:wall0).TotalSeconds)
  $a = $script:usedAccel
  if (-not $a) { if ($Accel -eq 'tcg') { $a = 'tcg' } else { $a = 'whpx' } }
  Out-Line "WCOS-RUN: test=$Test accel=$a exit=$code secs=$secs"
  exit $code
}
function Fail([string]$msg, [int]$code = 2) { Info "ERROR: $msg"; Finish $code }
# unexpected terminating errors still end with the WCOS-RUN line (exit 2)
trap { try { Info "ERROR: unexpected: $($_.Exception.Message)" } catch { }; Finish 2 }

if (-not (Test-Path -LiteralPath $BundleDir)) { Fail "bundle folder $BundleDir not found" }
if (-not (Test-Path -LiteralPath $Qemu)) { Fail "QEMU not found at $Qemu (install QEMU for Windows, or pass -Qemu <path>)" }
New-Item -ItemType Directory -Force -Path $LogDir | Out-Null
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'

# ------------------------------------------------------------------ SHA-256 verification
function Get-Sums {
  $sums = @{}
  $p = Join-Path $BundleDir 'SHA256SUMS'
  if (-not (Test-Path -LiteralPath $p)) { Fail "SHA256SUMS not found in $BundleDir" }
  foreach ($line in Get-Content -LiteralPath $p) {
    if ($line -match '^([0-9a-fA-F]{64})\s+\*?(.+?)\s*$') { $sums[$Matches[2]] = $Matches[1].ToLower() }
  }
  return $sums
}
function Test-Hash([string]$name, $sums, [switch]$Required) {
  $p = Join-Path $BundleDir $name
  if (-not (Test-Path -LiteralPath $p)) {
    if ($Required) { Info "  MISSING  $name"; return $false }
    return $true
  }
  if (-not $sums.ContainsKey($name)) { Info "  NO SUM   $name (not listed in SHA256SUMS)"; return (-not $Required) }
  $h = (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLower()
  if ($h -eq $sums[$name]) { Info "  ok       $name"; return $true }
  Info "  MISMATCH $name  got $h  expected $($sums[$name])"
  return $false
}
function Find-Zstd {
  if ($Zstd -and (Test-Path -LiteralPath $Zstd)) { return $Zstd }
  foreach ($c in @((Join-Path $Base 'tools\zstd.exe'), (Join-Path $BundleDir 'zstd.exe'))) {
    if (Test-Path -LiteralPath $c) { return $c }
  }
  $cmd = Get-Command zstd.exe -ErrorAction SilentlyContinue
  if ($cmd) { return $cmd.Source }
  return $null
}

$sums = Get-Sums
if (-not $SkipHash) {
  Info "verifying SHA256SUMS in $BundleDir"
  $ok = $true
  foreach ($n in @('bzImage-wcos', 'initramfs.cpio.gz')) { if (-not (Test-Hash $n $sums -Required)) { $ok = $false } }
  if ($Test -eq 'wine') {
    if (-not (Test-Hash 'rootfs-wine.ext4.zst' $sums)) { $ok = $false }
    $img = Join-Path $BundleDir 'rootfs-wine.ext4'
    if (-not (Test-Path -LiteralPath $img)) {
      $zst = Join-Path $BundleDir 'rootfs-wine.ext4.zst'
      if (-not (Test-Path -LiteralPath $zst)) { Fail 'neither rootfs-wine.ext4 nor rootfs-wine.ext4.zst is in the bundle' }
      if (-not $ok) { Fail 'SHA-256 verification failed; not decompressing' }
      $z = Find-Zstd
      if (-not $z) { Fail 'rootfs-wine.ext4 is not unpacked and zstd.exe was not found. Decompress first (README.md): cd C:\WCOS-VM\bundle; C:\WCOS-VM\tools\zstd.exe -d rootfs-wine.ext4.zst' }
      Info "decompressing rootfs-wine.ext4.zst with $z"
      & $z -d -q -f $zst -o $img
      if ($LASTEXITCODE -ne 0) { Fail "zstd failed (exit $LASTEXITCODE)" }
    }
    if (-not (Test-Hash 'rootfs-wine.ext4' $sums -Required)) { $ok = $false }
  }
  if (-not $ok) { Fail 'SHA-256 verification failed; not booting' }
} else {
  Info 'WARNING: -SkipHash given; bundle files not verified'
}

# ------------------------------------------------------------------ QEMU helpers
function Quote-Arg([string]$a) {
  if ($a -eq '' -or $a -match '[\s"]') { return $DQ + ($a -replace '"', '\"') + $DQ }
  return $a
}

# Runs QEMU once. Returns ExitCode, TimedOut, Seconds, Stderr text.
function Invoke-Qemu([string[]]$QemuArgs, [string]$Prefix, [int]$Limit) {
  $outFile = Join-Path $LogDir "$Prefix.stdout.txt"
  $errFile = Join-Path $LogDir "$Prefix.stderr.txt"
  $argLine = ($QemuArgs | ForEach-Object { Quote-Arg $_ }) -join ' '
  Set-Content -LiteralPath (Join-Path $LogDir "$Prefix.cmdline.txt") -Value ($DQ + $Qemu + $DQ + ' ' + $argLine) -Encoding ASCII
  Info ('qemu: ' + $DQ + $Qemu + $DQ + ' ' + $argLine)
  $t0 = Get-Date
  $spArgs = @{
    FilePath = $Qemu; ArgumentList = $argLine; WorkingDirectory = $BundleDir; NoNewWindow = $true; PassThru = $true
    RedirectStandardOutput = $outFile; RedirectStandardError = $errFile
  }
  $p = Start-Process @spArgs
  $null = $p.Handle   # cache the handle so ExitCode is readable after exit
  try { Wait-Process -Id $p.Id -Timeout $Limit -ErrorAction Stop } catch { }
  $timedOut = $false
  if (-not $p.HasExited) {
    $timedOut = $true
    Info "timeout after $Limit s; killing QEMU (pid $($p.Id))"
    try { Stop-Process -Id $p.Id -Force -ErrorAction Stop } catch { }
    try { $p.WaitForExit(10000) | Out-Null } catch { }
  }
  $secs = [int][math]::Round(((Get-Date) - $t0).TotalSeconds)
  $code = $null; try { $p.Refresh(); $code = $p.ExitCode } catch { }
  $err = ''
  if (Test-Path -LiteralPath $errFile) { $err = [string](Get-Content -LiteralPath $errFile -Raw) }
  if ($null -eq $err) { $err = '' }
  return @{ ExitCode = $code; TimedOut = $timedOut; Seconds = $secs; Stderr = $err }
}

function Test-AccelInitFailed($r) {
  if ($r.TimedOut) { return $false }
  $e = [string]$r.Stderr
  return ($e -match '(?i)(whpx|accelerator)') -and
         ($e -match '(?i)(fail|error|not available|not supported|unable|could not|cannot|invalid)')
}
function Test-CpuFailed($r) {
  if ($r.TimedOut) { return $false }
  return ([string]$r.Stderr) -match '(?i)(unable to find (cpu|a CPU) model|cpu model|unsupported cpu|cpu does not support|whpx.*cpu)'
}

# ------------------------------------------------------------------ test setup (mirrors the box scripts)
if ($Test -eq 'boot') {
  if (-not $Mem) { $Mem = '512M' }
  if ($TimeoutSec -le 0) { $TimeoutSec = 300 }
} else {
  if (-not $Mem) { $Mem = '3G' }
  if ($TimeoutSec -le 0) { $TimeoutSec = 3000 }
}

$resultsTar = Join-Path $BundleDir 'results.tar'
$resultsOut = Join-Path $LogDir "wine-results-$stamp"
function Reset-ResultsTar {
  # blank 64 MiB results disk, as wine-boot-test.sh does with truncate -s 0; truncate -s 64M
  $fs = [System.IO.File]::Open($resultsTar, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write)
  try { $fs.SetLength(64MB) } finally { $fs.Close() }
}
if ($Test -eq 'wine') {
  Reset-ResultsTar
  New-Item -ItemType Directory -Force -Path $resultsOut | Out-Null
}

function Get-QemuArgs([string]$A, [string]$C, [string]$SerialLog) {
  $a = @('-machine', 'q35', '-accel', $A, '-cpu', $C, '-smp', "$Smp", '-m', $Mem,
         '-nic', 'none', '-display', 'none', '-serial', "file:$SerialLog", '-monitor', 'none', '-no-reboot')
  if ($Test -eq 'boot') {
    $a += @('-kernel', 'bzImage-wcos', '-initrd', 'initramfs.cpio.gz',
            '-append', 'console=ttyS0 panic=-1 loglevel=4')
  } else {
    $a += @('-snapshot', '-kernel', 'bzImage-wcos',
            '-drive', 'file=rootfs-wine.ext4,format=raw,if=virtio',
            '-drive', 'file=results.tar,format=raw,if=virtio,snapshot=off',
            '-append', 'console=ttyS0 root=/dev/vda rw rootfstype=ext4 init=/sbin/wcos-guest-init panic=-1 loglevel=4')
  }
  return $a
}

function Get-CpuList([string]$A) {
  if ($Cpu) { return @($Cpu) }
  if ($A -eq 'whpx') { return @('host', 'qemu64') }
  return @('max')
}

$accelOrder = if ($Accel -eq 'auto') { @('whpx', 'tcg') } else { @($Accel) }
$final = $null; $usedCpu = ''; $serialLog = ''; $attempt = 0
foreach ($A in $accelOrder) {
  $cpuList = @(Get-CpuList $A)
  for ($i = 0; $i -lt $cpuList.Count; $i++) {
    $C = $cpuList[$i]
    $attempt++
    $tag = "$Test-$stamp-$A-" + ($C -replace '[^A-Za-z0-9]', '_')
    $serialLog = Join-Path $LogDir "$tag.serial.log"
    if ($Test -eq 'wine' -and $attempt -gt 1) { Reset-ResultsTar }
    Info "booting test=$Test accel=$A cpu=$C smp=$Smp mem=$Mem timeout=$($TimeoutSec)s"
    $r = Invoke-Qemu (Get-QemuArgs $A $C $serialLog) $tag $TimeoutSec
    $final = $r; $usedAccel = $A; $usedCpu = $C
    if ((Test-CpuFailed $r) -and ($i -lt $cpuList.Count - 1)) {
      Info "CPU model '$C' rejected; retrying with '$($cpuList[$i + 1])'. QEMU said:"
      Info ("  qemu stderr: " + ([string]$r.Stderr).Trim())
      continue
    }
    break
  }
  if ($A -eq 'whpx' -and $Accel -eq 'auto' -and ((Test-AccelInitFailed $final) -or (Test-CpuFailed $final))) {
    Info 'WHPX failed to initialize; falling back to TCG (software emulation, slower). QEMU said:'
    Info ("  qemu stderr: " + ([string]$final.Stderr).Trim())
    continue
  }
  break
}

# ------------------------------------------------------------------ collect log and check markers
$log = ''
if (Test-Path -LiteralPath $serialLog) { $log = [System.IO.File]::ReadAllText($serialLog) }
$combined = Join-Path $LogDir "$Test-$stamp.log"
[System.IO.File]::WriteAllText($combined, $log + [Environment]::NewLine + '----- qemu stderr -----' + [Environment]::NewLine + [string]$final.Stderr)
$lines = $log -split "\r?\n"
try { Copy-Item -LiteralPath $combined -Destination (Join-Path $LogDir "$Test-latest.log") -Force } catch { }

$script:pass = 0; $script:failed = 0
function Expect([string]$Pattern, [string]$Label) {
  if ([regex]::IsMatch($log, $Pattern, 'Multiline')) { $script:pass++; Info "  ok   $Label" }
  else { $script:failed++; Info "  FAIL $Label" }
}

# pass the guest serial console through unchanged (only trailing CR removed)
foreach ($l in $lines) { Out-Line ($l.TrimEnd([char]13)) }

if ($Test -eq 'boot') {
  Info "boot finished in $($final.Seconds)s, log: $combined"
  Expect 'WCOS-INIT: started on kernel' 'WCOS-INIT: started on kernel'
  Expect "cpus $Smp[ \t]*\r?$" "cpus $Smp"
  Expect 'Hello from a Windows PE executable' 'Hello from a Windows PE executable'
  Expect 'hello_min\.exe exit=42' 'hello_min.exe exit=42'
  Expect 'WCOS-BOOT-OK' 'WCOS-BOOT-OK'
} else {
  $tarExe = Join-Path $env:SystemRoot 'System32\tar.exe'
  if (-not (Test-Path -LiteralPath $tarExe)) { $tarExe = 'tar.exe' }
  try { & $tarExe -xf $resultsTar -C $resultsOut 2>$null } catch { }
  Info "qemu exit=$($final.ExitCode) after $($final.Seconds)s; log: $combined; results: $resultsOut"
  Expect 'WCOS-GUEST: kernel 7\.3\.9-wcos' 'WCOS-GUEST: kernel 7.3.9-wcos'
  Expect 'WCOS-WINE: wine-10' 'WCOS-WINE: wine-10'
  Expect 'WCOS-WINE: 7zr add rc=0' 'WCOS-WINE: 7zr add rc=0'
  Expect 'WCOS-WINE: 7zr extract rc=0' 'WCOS-WINE: 7zr extract rc=0'
  Expect 'WCOS-WINE: 7zr checksum verify PASS' 'WCOS-WINE: 7zr checksum verify PASS'
  Expect 'WCOS-WINE: done' 'WCOS-WINE: done'
}

$wall = [int][math]::Round(((Get-Date) - $script:wall0).TotalSeconds)
if ($Test -eq 'boot') {
  Out-Line "boot-test: $($script:pass) passed, $($script:failed) failed"
} else {
  Out-Line "wine-boot-test: $($script:pass) passed, $($script:failed) failed ($($final.Seconds)s)"
  $m = [regex]::Match($log, 'WCOS-WINE: summary \d+ passed, \d+ failed')
  if ($m.Success) { Out-Line $m.Value } else { Info 'WCOS-WINE: summary line NOT FOUND' }
}
if ($final.TimedOut) { Info "note: QEMU was killed by the $TimeoutSec s timeout" }
Info "accelerator in effect: $usedAccel (cpu $usedCpu, smp $Smp, mem $Mem)"
Info "wall time: $($wall)s (includes SHA-256 verification; QEMU run $($final.Seconds)s)"
Info "log: $combined (copy: $(Join-Path $LogDir "$Test-latest.log"))"
$code = 0
if ($final.TimedOut) { $code = 3 }
elseif ($script:failed -gt 0) {
  $code = 1
  if ((-not $log.Trim()) -and ((Test-AccelInitFailed $final) -or (Test-CpuFailed $final) -or ($final.ExitCode -ne 0))) { $code = 4 }
}
Finish $code
