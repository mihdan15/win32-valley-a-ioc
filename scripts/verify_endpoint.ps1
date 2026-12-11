# ============================================================
# Win32/Valley.A — Endpoint Verification Script
# Author   : Internal Security Team
# Date     : 2026-12-11
# Purpose  : Verifikasi apakah endpoint masih memiliki sisa
#            artefak persistensi Win32/Valley.A
# Run as   : Administrator
# Target   : Windows 10/11
# ============================================================

$MALWARE_NAME  = "Win32/Valley.A"
$INCIDENT_DATE = "2026-10-30"
$REPORT_PATH   = "$env:TEMP\valley_a_check_$(Get-Date -Format 'yyyyMMdd_HHmmss').txt"

$findings = @()
$riskLevel = "CLEAN"

function Write-Section($title) {
    Write-Host "`n$('='*60)" -ForegroundColor Cyan
    Write-Host " $title" -ForegroundColor Cyan
    Write-Host $('='*60) -ForegroundColor Cyan
}

function Add-Finding($severity, $description, $detail) {
    $script:findings += [PSCustomObject]@{
        Severity    = $severity
        Description = $description
        Detail      = $detail
        Time        = (Get-Date -Format "yyyy-MM-dd HH:mm:ss")
    }
    if ($severity -eq "HIGH")   { $script:riskLevel = "HIGH" }
    if ($severity -eq "MEDIUM" -and $script:riskLevel -ne "HIGH") { $script:riskLevel = "MEDIUM" }

    $color = switch ($severity) {
        "HIGH"   { "Red" }
        "MEDIUM" { "Yellow" }
        "LOW"    { "Cyan" }
        default  { "White" }
    }
    Write-Host "  [$severity] $description" -ForegroundColor $color
    Write-Host "         $detail" -ForegroundColor Gray
}

Write-Host @"

  ██╗   ██╗ █████╗ ██╗     ██╗     ███████╗██╗   ██╗      █████╗
  ██║   ██║██╔══██╗██║     ██║     ██╔════╝╚██╗ ██╔╝     ██╔══██╗
  ██║   ██║███████║██║     ██║     █████╗   ╚████╔╝      ███████║
  ╚██╗ ██╔╝██╔══██║██║     ██║     ██╔══╝    ╚██╔╝       ██╔══██║
   ╚████╔╝ ██║  ██║███████╗███████╗███████╗   ██║        ██║  ██║
    ╚═══╝  ╚═╝  ╚═╝╚══════╝╚══════╝╚══════╝   ╚═╝        ╚═╝  ╚═╝
  Win32/Valley.A — Endpoint Verification Script v1.0
  Computer: $env:COMPUTERNAME | User: $env:USERNAME | $(Get-Date)
"@ -ForegroundColor Green

# ─────────────────────────────────────────────────────────
# 1. CEK REGISTRY FILELESS PAYLOAD
# ─────────────────────────────────────────────────────────
Write-Section "1. Registry Fileless Payload (HKCU\Console\0)"
try {
    $regPath = "HKCU:\Console\0"
    $regVal  = Get-ItemProperty -Path $regPath -ErrorAction Stop
    $size    = ($regVal | ConvertTo-Json).Length
    Add-Finding "HIGH" "DITEMUKAN! Registry key mencurigakan ada" "Path: $regPath | Data size: ~$size bytes"
    Write-Host "  → Payload fileless kemungkinan masih tertanam!" -ForegroundColor Red
} catch {
    Write-Host "  ✅ HKCU\Console\0 tidak ditemukan (bersih)" -ForegroundColor Green
}

# ─────────────────────────────────────────────────────────
# 2. CEK SERVICE BARU SEJAK TANGGAL INFEKSI
# ─────────────────────────────────────────────────────────
Write-Section "2. Windows Service (Event ID 7045 — Service Installed)"
try {
    $events = Get-WinEvent -LogName System -ErrorAction Stop |
        Where-Object { $_.Id -eq 7045 -and $_.TimeCreated -gt [DateTime]$INCIDENT_DATE }
    if ($events) {
        foreach ($ev in $events) {
            Add-Finding "HIGH" "Service baru terinstal setelah tanggal infeksi" `
                "Time: $($ev.TimeCreated) | $($ev.Message -replace '\s+', ' ')"
        }
    } else {
        Write-Host "  ✅ Tidak ada service baru yang terinstal sejak $INCIDENT_DATE" -ForegroundColor Green
    }
} catch {
    Write-Host "  ⚠️ Tidak bisa akses System Event Log: $_" -ForegroundColor Yellow
}

# ─────────────────────────────────────────────────────────
# 3. CEK SCHEDULED TASKS MENCURIGAKAN
# ─────────────────────────────────────────────────────────
Write-Section "3. Scheduled Tasks Mencurigakan"
$tasks = Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object {
    # Task dibuat setelah tanggal infeksi
    ($_.Date -gt $INCIDENT_DATE) -or
    # Nama task berisi karakter non-standar
    ($_.TaskName -match '[^\w\s\-\.]') -or
    # Action menjalankan file dengan ekstensi mencurigakan
    ($_.Actions | Where-Object { $_.Execute -match 'db-shm|B12301|Valley|\.dlL' })
}
if ($tasks) {
    foreach ($t in $tasks) {
        Add-Finding "MEDIUM" "Scheduled Task mencurigakan ditemukan" `
            "Name: $($t.TaskName) | Path: $($t.TaskPath) | Date: $($t.Date)"
    }
} else {
    Write-Host "  ✅ Tidak ada Scheduled Task mencurigakan" -ForegroundColor Green
}

# ─────────────────────────────────────────────────────────
# 4. CEK PREFETCH — JEJAK EKSEKUSI
# ─────────────────────────────────────────────────────────
Write-Section "4. Prefetch Files (Jejak Eksekusi Binary)"
$prefetchNames = @(
    "SETTINGM*", "B12301*", "SETTINGSDATABASE*", "VALLEY*", "MEMERIKSA*"
)
$prefetchDir = "C:\Windows\Prefetch"
$found = $false
foreach ($pattern in $prefetchNames) {
    $pf = Get-ChildItem -Path $prefetchDir -Filter $pattern -ErrorAction SilentlyContinue
    foreach ($f in $pf) {
        $found = $true
        Add-Finding "HIGH" "Prefetch ditemukan — binary pernah dieksekusi!" `
            "File: $($f.Name) | Last run: $($f.LastWriteTime)"
    }
}
if (-not $found) {
    Write-Host "  ✅ Tidak ada prefetch terkait malware ditemukan" -ForegroundColor Green
}

# ─────────────────────────────────────────────────────────
# 5. CEK PROSES BERJALAN SAAT INI
# ─────────────────────────────────────────────────────────
Write-Section "5. Running Processes"
$suspProcs = Get-Process -ErrorAction SilentlyContinue | Where-Object {
    $_.Name -match 'SettingsDatabase|db-shm|SETTINGM|B12301'
}
if ($suspProcs) {
    foreach ($p in $suspProcs) {
        Add-Finding "HIGH" "Proses mencurigakan sedang berjalan!" `
            "Name: $($p.Name) | PID: $($p.Id) | Path: $($p.Path)"
    }
} else {
    Write-Host "  ✅ Tidak ada proses mencurigakan yang berjalan" -ForegroundColor Green
}

# ─────────────────────────────────────────────────────────
# 6. CEK FILE MALWARE DI DISK
# ─────────────────────────────────────────────────────────
Write-Section "6. File Malware di Disk"
$malwareHashes = @(
    "be0d1a232a593f6e6020fcc122663966b79819c139ab00f3513af45c8222057a",  # ZIP
    "633cb7b5381b494f89d9c7bd538d941c9d35e2ca7ffbb23865852b03644d050f",  # Is.dlL
    "019d3ee00b5bdd92618659e6ee0ab8388930be361a5ba30fcb150b1b4f8b0351"   # SETTINGM.exe
)
$searchPaths = @(
    "$env:USERPROFILE\Downloads",
    "$env:USERPROFILE\Desktop",
    "$env:USERPROFILE\Documents",
    "$env:TEMP",
    "$env:APPDATA",
    "$env:LOCALAPPDATA",
    "C:\ProgramData"
)
$fileFound = $false
foreach ($path in $searchPaths) {
    if (Test-Path $path) {
        $files = Get-ChildItem -Path $path -Recurse -ErrorAction SilentlyContinue |
            Where-Object { $_.Extension -in @('.zip', '.vhd', '.exe', '.dll', '.dlL') -and
                           $_.Length -gt 100KB }
        foreach ($f in $files) {
            try {
                $hash = (Get-FileHash -Path $f.FullName -Algorithm SHA256 -ErrorAction Stop).Hash.ToLower()
                if ($malwareHashes -contains $hash) {
                    $fileFound = $true
                    Add-Finding "HIGH" "File malware ditemukan di disk!" `
                        "Path: $($f.FullName) | SHA256: $hash"
                }
            } catch {}
        }
    }
}
if (-not $fileFound) {
    Write-Host "  ✅ Tidak ada file malware ditemukan di path umum" -ForegroundColor Green
    Write-Host "  ℹ️  Scan terbatas pada folder umum saja" -ForegroundColor Gray
}

# ─────────────────────────────────────────────────────────
# 7. CEK RUN KEYS REGISTRY
# ─────────────────────────────────────────────────────────
Write-Section "7. Registry Autorun Keys"
$runKeys = @(
    "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run",
    "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run",
    "HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce",
    "HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce"
)
foreach ($key in $runKeys) {
    $entries = Get-ItemProperty -Path $key -ErrorAction SilentlyContinue
    if ($entries) {
        $entries.PSObject.Properties | Where-Object { $_.Name -notlike "PS*" } | ForEach-Object {
            $val = $_.Value
            if ($val -match 'db-shm|B12301|SETTINGM|Valley|\.dlL|Memeriksa') {
                Add-Finding "HIGH" "Autorun key mencurigakan ditemukan" `
                    "Key: $key\$($_.Name) = $val"
            }
        }
    }
}
Write-Host "  ✅ Selesai cek autorun keys" -ForegroundColor Green

# ─────────────────────────────────────────────────────────
# RINGKASAN
# ─────────────────────────────────────────────────────────
Write-Section "RINGKASAN HASIL"

$color = switch ($riskLevel) {
    "HIGH"   { "Red" }
    "MEDIUM" { "Yellow" }
    default  { "Green" }
}

Write-Host "  Status: $riskLevel" -ForegroundColor $color
Write-Host "  Total temuan: $($findings.Count)"

if ($findings.Count -gt 0) {
    Write-Host "`n  Detail Temuan:" -ForegroundColor Yellow
    $findings | Format-Table -AutoSize
}

# Simpan laporan
$output = @"
Win32/Valley.A Endpoint Verification Report
Computer  : $env:COMPUTERNAME
User      : $env:USERNAME
Date      : $(Get-Date)
Risk Level: $riskLevel
Findings  : $($findings.Count)

$($findings | Format-Table -AutoSize | Out-String)
"@

$output | Out-File -FilePath $REPORT_PATH -Encoding UTF8
Write-Host "`n  Laporan disimpan ke: $REPORT_PATH" -ForegroundColor Cyan

if ($riskLevel -eq "HIGH") {
    Write-Host @"

  ⚠️  TINDAKAN DIPERLUKAN:
  1. Isolasi mesin dari jaringan SEGERA
  2. Laporkan ke tim keamanan / ESET XDR console
  3. Jangan restart mesin sebelum melakukan forensic imaging
  4. Hubungi: [kontak tim keamanan Anda]
"@ -ForegroundColor Red
} elseif ($riskLevel -eq "MEDIUM") {
    Write-Host "`n  ⚠️  Investigasi lebih lanjut diperlukan. Hubungi tim keamanan." -ForegroundColor Yellow
} else {
    Write-Host "`n  ✅ Tidak ditemukan artefak aktif. Monitor tetap diperlukan." -ForegroundColor Green
}
