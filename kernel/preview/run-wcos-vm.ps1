# SPDX-License-Identifier: MPL-2.0
<#
.SYNOPSIS
    Standalone, non-admin Windows QEMU/OVMF launcher for a WCOS VM preview bundle.

.DESCRIPTION
    Auto-detects QEMU (x86_64), OVMF UEFI firmware, and WHPX/TCG acceleration on
    Windows, verifies SHA256SUMS, and boots the packaged WCOS image through a
    per-run qcow2 overlay so the base image is never modified.

.EXAMPLE
    .\run-wcos-vm.ps1 -Check
    .\run-wcos-vm.ps1
    .\run-wcos-vm.ps1 -SerialLog .\boot.log -Timeout 300
    .\run-wcos-vm.ps1 -Persist .\vm-state
#>
[CmdletBinding()]
param(
    [string]$Image = "",
    [int]$Mem = 0,
    [int]$Smp = 4,
    [ValidateSet("auto", "whpx", "tcg")]
    [string]$Accel = "auto",
    [string]$SerialLog = "",
    [string]$Persist = "",
    [int]$Timeout = 0,
    [switch]$KeepReboot,
    [switch]$NoVerify,
    [switch]$Check,
    [string]$QemuDir = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$BundleDir = $PSScriptRoot

function Fail {
    param([string]$Message)
    [Console]::Error.WriteLine("run-wcos-vm.ps1: $Message")
    exit 1
}

function Find-Tool {
    param(
        [string]$ExeName,
        [string[]]$SearchDirs
    )
    foreach ($dir in $SearchDirs) {
        if (-not [string]::IsNullOrWhiteSpace($dir)) {
            $candidate = Join-Path $dir $ExeName
            if (Test-Path -LiteralPath $candidate -PathType Leaf) {
                return (Resolve-Path -LiteralPath $candidate).Path
            }
        }
    }
    $cmd = Get-Command $ExeName -ErrorAction SilentlyContinue
    if ($null -ne $cmd -and -not [string]::IsNullOrWhiteSpace($cmd.Source)) {
        return $cmd.Source
    }
    return $null
}

function Find-OvmfPair {
    param([string]$QemuBinDir)

    if (-not [string]::IsNullOrWhiteSpace($env:OVMF_CODE) -and -not [string]::IsNullOrWhiteSpace($env:OVMF_VARS)) {
        if ((Test-Path -LiteralPath $env:OVMF_CODE -PathType Leaf) -and (Test-Path -LiteralPath $env:OVMF_VARS -PathType Leaf)) {
            return @{
                Code = (Resolve-Path -LiteralPath $env:OVMF_CODE).Path
                Vars = (Resolve-Path -LiteralPath $env:OVMF_VARS).Path
            }
        }
    }

    $shareDirs = @()
    if (-not [string]::IsNullOrWhiteSpace($QemuBinDir)) {
        $shareDirs += (Join-Path $QemuBinDir "share")
        $shareDirs += (Join-Path (Split-Path -Parent $QemuBinDir) "share\qemu")
        $shareDirs += (Join-Path $QemuBinDir "share\ovmf")
    }
    $shareDirs += @(
        (Join-Path $env:ProgramFiles "qemu\share"),
        (Join-Path ${env:ProgramFiles(x86)} "qemu\share"),
        "C:\msys64\ucrt64\share\qemu",
        "C:\msys64\mingw64\share\qemu"
    )

    $pairs = @(
        @("edk2-x86_64-code.fd", "edk2-i386-vars.fd"),
        @("OVMF_CODE_4M.fd", "OVMF_VARS_4M.fd"),
        @("OVMF_CODE.fd", "OVMF_VARS.fd")
    )

    foreach ($dir in $shareDirs) {
        if ([string]::IsNullOrWhiteSpace($dir) -or -not (Test-Path -LiteralPath $dir -PathType Container)) {
            continue
        }
        foreach ($pair in $pairs) {
            $c = Join-Path $dir $pair[0]
            $v = Join-Path $dir $pair[1]
            if ((Test-Path -LiteralPath $c -PathType Leaf) -and (Test-Path -LiteralPath $v -PathType Leaf)) {
                return @{
                    Code = (Resolve-Path -LiteralPath $c).Path
                    Vars = (Resolve-Path -LiteralPath $v).Path
                }
            }
        }
    }

    # Official Windows QEMU installers often ship edk2-x86_64-code.fd without edk2-i386-vars.fd.
    # Fall back to read-only code pflash when no matching NVRAM template is present.
    foreach ($dir in $shareDirs) {
        if ([string]::IsNullOrWhiteSpace($dir) -or -not (Test-Path -LiteralPath $dir -PathType Container)) {
            continue
        }
        foreach ($pair in $pairs) {
            $c = Join-Path $dir $pair[0]
            if (Test-Path -LiteralPath $c -PathType Leaf) {
                return @{
                    Code = (Resolve-Path -LiteralPath $c).Path
                    Vars = $null
                }
            }
        }
    }
    return $null
}

function Test-Sha256Sums {
    param([string]$Dir)
    $sumsPath = Join-Path $Dir "SHA256SUMS"
    if (-not (Test-Path -LiteralPath $sumsPath -PathType Leaf)) {
        return
    }
    $lines = Get-Content -LiteralPath $sumsPath
    foreach ($raw in $lines) {
        $line = $raw.Trim()
        if ([string]::IsNullOrWhiteSpace($line)) {
            continue
        }
        if ($line -notmatch '^([0-9a-fA-F]{64})\s+\*?(.+)$') {
            Fail "invalid SHA256SUMS line: $line"
        }
        $expected = $Matches[1].ToLowerInvariant()
        $relPath = $Matches[2].Trim()
        $target = Join-Path $Dir $relPath
        if (-not (Test-Path -LiteralPath $target -PathType Leaf)) {
            Fail "SHA256SUMS check failed: missing file '$relPath'"
        }
        $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $target).Hash.ToLowerInvariant()
        if ($actual -ne $expected) {
            Fail "SHA256SUMS mismatch for '$relPath' (expected $expected, got $actual)"
        }
    }
}

function Resolve-Accel {
    param(
        [string]$Requested,
        [string]$QemuBin
    )
    if ($Requested -ne "auto") {
        return $Requested
    }
    try {
        $helpOut = & $QemuBin -accel help 2>&1 | Out-String
        if ($helpOut -match '\bwhpx\b') {
            # Check whether Windows Hypervisor Platform is active without requiring admin rights.
            $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction SilentlyContinue
            if ($null -ne $cs -and $cs.HypervisorPresent) {
                return "whpx"
            }
        }
    } catch {
        # Fall back cleanly to TCG software emulation.
    }
    return "tcg"
}

# 1. Locate disk image
if ([string]::IsNullOrWhiteSpace($Image)) {
    $candidates = @()
    $candidates += Get-ChildItem -LiteralPath $BundleDir -Filter "wcos-*.qcow2" -File -ErrorAction SilentlyContinue | Sort-Object Name
    $candidates += Get-ChildItem -LiteralPath $BundleDir -Filter "wcos-*.img" -File -ErrorAction SilentlyContinue | Sort-Object Name
    if ($candidates.Count -eq 0) {
        Fail "no wcos-*.qcow2 or wcos-*.img found in $BundleDir (pass -Image PATH)"
    }
    $Image = $candidates[0].FullName
}
if (-not (Test-Path -LiteralPath $Image -PathType Leaf)) {
    Fail "image not found: $Image"
}
$ImageAbs = (Resolve-Path -LiteralPath $Image).Path
if ($Mem -le 0) {
    $imgBase = [System.IO.Path]::GetFileName($ImageAbs)
    $Mem = if ($imgBase -like "*wine*") { 3072 } else { 2048 }
}
$BaseFmt = if ($ImageAbs.EndsWith(".qcow2", [System.StringComparison]::OrdinalIgnoreCase)) { "qcow2" } else { "raw" }

# 2. Verify SHA256SUMS unless -NoVerify
if (-not $NoVerify) {
    Test-Sha256Sums -Dir $BundleDir
}

# 3. Locate QEMU and qemu-img
$searchDirs = @(
    $QemuDir,
    $env:QEMU_DIR,
    (Join-Path $env:ProgramFiles "qemu"),
    (Join-Path ${env:ProgramFiles(x86)} "qemu"),
    (Join-Path $env:LOCALAPPDATA "Programs\qemu"),
    "C:\msys64\ucrt64\bin",
    "C:\msys64\mingw64\bin"
)

$QemuBin = Find-Tool -ExeName "qemu-system-x86_64.exe" -SearchDirs $searchDirs
if (-not $QemuBin) {
    Fail "qemu-system-x86_64.exe not found (install QEMU for Windows, e.g. winget install SoftwareFreedomConservancy.QEMU, or pass -QemuDir)"
}
$QemuImg = Find-Tool -ExeName "qemu-img.exe" -SearchDirs $searchDirs
if (-not $QemuImg) {
    Fail "qemu-img.exe not found next to QEMU or on PATH"
}

$QemuBinDir = Split-Path -Parent $QemuBin
$Ovmf = Find-OvmfPair -QemuBinDir $QemuBinDir
if ($null -eq $Ovmf) {
    Fail "OVMF UEFI firmware not found under $QemuBinDir\share (set OVMF_CODE and OVMF_VARS env vars)"
}

$SelectedAccel = Resolve-Accel -Requested $Accel -QemuBin $QemuBin

if ($Check) {
    $codeName = Split-Path -Leaf $Ovmf.Code
    $fwLabel = if ($null -ne $Ovmf.Vars) { "$codeName + $(Split-Path -Leaf $Ovmf.Vars)" } else { "$codeName (code-only)" }
    Write-Output "wcos-vm-check: OK ($BaseFmt, accel: $SelectedAccel, $fwLabel)"
    exit 0
}

# 4. Prepare non-destructive overlay and private OVMF_VARS copy
$TempCreated = $false
if (-not [string]::IsNullOrWhiteSpace($Persist)) {
    New-Item -ItemType Directory -Path $Persist -Force | Out-Null
    $WorkDir = (Resolve-Path -LiteralPath $Persist).Path
} else {
    $WorkDir = Join-Path ([System.IO.Path]::GetTempPath()) ("wcos-vm-" + [System.Guid]::NewGuid().ToString("N").Substring(0, 8))
    New-Item -ItemType Directory -Path $WorkDir -Force | Out-Null
    $TempCreated = $true
}

try {
    $OverlayPath = Join-Path $WorkDir "overlay.qcow2"
    $VarsCopy = Join-Path $WorkDir "OVMF_VARS.fd"

    if (-not (Test-Path -LiteralPath $OverlayPath -PathType Leaf)) {
        & $QemuImg create -q -f qcow2 -F $BaseFmt -b $ImageAbs $OverlayPath
        if ($LASTEXITCODE -ne 0) {
            Fail "qemu-img create overlay failed (exit $LASTEXITCODE)"
        }
    }
    $QemuArgs = @(
        "-machine", "q35",
        "-m", "$Mem",
        "-smp", "$Smp",
        "-nographic",
        "-nic", "none",
        "-device", "i6300esb,id=wdt0",
        "-watchdog-action", "reset",
        "-drive", "if=pflash,format=raw,readonly=on,file=$($Ovmf.Code)"
    )
    if ($null -ne $Ovmf.Vars) {
        if (-not (Test-Path -LiteralPath $VarsCopy -PathType Leaf)) {
            Copy-Item -LiteralPath $Ovmf.Vars -Destination $VarsCopy -Force
        }
        $QemuArgs += @("-drive", "if=pflash,format=raw,file=$VarsCopy")
    }
    $QemuArgs += @("-drive", "if=virtio,format=qcow2,file=$OverlayPath")

    if ($SelectedAccel -eq "whpx") {
        $QemuArgs += @("-accel", "whpx,kernel-irqchip=off", "-cpu", "max")
    } else {
        $QemuArgs += @("-accel", "tcg", "-cpu", "max")
    }

    if (-not $KeepReboot) {
        $QemuArgs += "-no-reboot"
    }

    if (-not [string]::IsNullOrWhiteSpace($SerialLog)) {
        $logParent = Split-Path -Parent $SerialLog
        if (-not [string]::IsNullOrWhiteSpace($logParent)) {
            New-Item -ItemType Directory -Path $logParent -Force | Out-Null
        }
        $QemuArgs += @("-serial", "file:$SerialLog")
    } else {
        $QemuArgs += @("-serial", "mon:stdio")
    }

    Write-Output "run-wcos-vm.ps1: booting $ImageAbs (accel=$SelectedAccel, mem=${Mem}M, smp=$Smp, overlay=$OverlayPath)"

    if ($Timeout -gt 0) {
        $quotedArgs = ($QemuArgs | ForEach-Object {
            if ($_ -match '[\s"]') { '"' + ($_ -replace '"', '\"') + '"' } else { $_ }
        }) -join ' '
        $proc = Start-Process -FilePath $QemuBin -ArgumentList $quotedArgs -NoNewWindow -PassThru
        if (-not $proc.WaitForExit($Timeout * 1000)) {
            try { $proc.Kill() } catch {}
            Fail "VM timed out after ${Timeout}s"
        }
        exit $proc.ExitCode
    } else {
        & $QemuBin @QemuArgs
        exit $LASTEXITCODE
    }
} finally {
    if ($TempCreated -and (Test-Path -LiteralPath $WorkDir)) {
        Remove-Item -LiteralPath $WorkDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
