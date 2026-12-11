# Attack Chain — Win32/Valley.A

## Diagram Lengkap

```
THREAT ACTOR (China-nexus, tentatif)
         │
         │  Email phishing
         │  Subject: "Rekonsiliasi Akun" (Account Reconciliation)
         ▼
┌─────────────────────────────────────────────────────┐
│  DELIVERY — Rekonsiliasi Akun.zip                   │
│  SHA256: be0d1a23...2057a                           │
│  Teknik: Spearphishing Attachment (T1566.001)       │
└─────────────────────────────────────────────────────┘
         │
         │ User ekstrak ZIP
         ▼
┌─────────────────────────────────────────────────────┐
│  CONTAINER — Memeriksa.vhd                          │
│  Format: Virtual Hard Disk (exFAT partition)        │
│  Teknik: Mark-of-the-Web Bypass (T1553.005)         │
│  → File di dalam VHD tidak mendapat MOTW flag       │
│  → SmartScreen tidak muncul saat dieksekusi         │
└─────────────────────────────────────────────────────┘
         │
         │ User double-click B12301230102092.exe
         ▼
┌─────────────────────────────────────────────────────┐
│  EXECUTION — B12301230102092.exe (SETTINGM.exe)     │
│  SHA256: 019d3ee0...8b0351                          │
│  Publisher: 内蒙古蒙科立软件有限责任公司 (sah)       │
│  Teknik: DLL Side-Loading (T1574.002)               │
│  → Windows loads "Is.dll" dari direktori yang sama  │
│  → Case-insensitive: Is.dll = Is.dlL ✓              │
└─────────────────────────────────────────────────────┘
         │
         │ LoadLibrary("Is.dll") → memuat Is.dlL
         ▼
┌─────────────────────────────────────────────────────┐
│  PAYLOAD — Is.dlL (DllMain dipanggil)               │
│  SHA256: 633cb7b5...44d050f                         │
│  Compiled: 2026-10-29 (1 hari sebelum paket)        │
│                                                     │
│  ┌─ Stage A: Anti-Analysis                          │
│  │  • Semua export → 1 alamat (obfuscated dispatch) │
│  │  • Noise padding 4MB (OneDrive/Edge resources)   │
│  │  • String build char-by-char ("K"+"E"+"R"...)   │
│  │  • Section .正在 (Chinese chars, entropy 7.49)   │
│  │                                                  │
│  ├─ Stage B: Dropper                                │
│  │  • SHGetFolderPathW → %COMMONAPPDATA%            │
│  │  • Decode config terenkripsi (hex strings)       │
│  │  • Tulis payload ke disk (path tersembunyi)      │
│  │  • RegCreateKeyExW(HKCU, ...) → autorun          │
│  │  • ShellExecuteExW → eksekusi payload            │
│  │                                                  │
│  ├─ Stage C: Persistence                            │
│  │  • CreateServiceW (AutoStart, 3x retry)          │
│  │  • Payload fileless di HKCU\Console\0            │
│  │                                                  │
│  └─ Stage D: Injection                              │
│     • LoadLibrary "KERNEL32.dll" (manual, per-char) │
│     • VirtualAllocEx → memori RWX di proses lain    │
│     • WriteProcessMemory → injeksi shellcode        │
│     • Thread C2 (_beginthreadex + Sleep 3000)       │
└─────────────────────────────────────────────────────┘
         │
         │ Payload stage-2 dijatuhkan & dieksekusi
         ▼
┌─────────────────────────────────────────────────────┐
│  STAGE-2 — SettingsDatabase.db-shm.exe             │
│  26 instance, 26 hash berbeda (POLYMORPHIC)         │
│  Rentang: 06:34–06:51 UTC, 30 Okt 2026             │
│  Menyamar sebagai SQLite WAL file                   │
│                                                     │
│  ████████████████████████████████████              │
│  █ ESET Advanced Memory Scanner mendeteksi █       │
│  █ Semua 26 instance → DELETED             █       │
│  ████████████████████████████████████████          │
└─────────────────────────────────────────────────────┘
         │
         │ ? (tidak terkonfirmasi)
         ▼
┌─────────────────────────────────────────────────────┐
│  C2 COMMUNICATION (?)                               │
│  • WinINet HTTP/HTTPS                               │
│  • WS2_32 raw socket                               │
│  • URLDownloadToFileW (download stage-3?)           │
│  Status: BELUM TERKONFIRMASI (C2 domain tidak       │
│          ditemukan plaintext — kemungkinan di dalam │
│          section .正在 yang terenkripsi)             │
└─────────────────────────────────────────────────────┘
```

## Timeline Kejadian

| Waktu (UTC) | Kejadian |
|---|---|
| 2026-10-29 17:03 | `Is.dlL` dikompilasi oleh threat actor |
| 2026-10-30 12:31 | `Memeriksa.vhd` dan ZIP disiapkan (timestamp VHD) |
| 2026-10-30 ~06:30 | File ZIP diterima dan diekstrak oleh korban |
| 2026-10-30 06:34 | ESET AMS pertama kali mendeteksi `SettingsDatabase.db-shm.exe` |
| 2026-10-30 06:34–06:51 | 26 instance payload polimorfik dideteksi dan dihapus |
| 2026-10-30 06:43 | ESET XDR membuat Incident ID d9ee6c06 |
| 2026-10-30 06:51 | Deteksi terakhir — aktivitas berhenti |
| 2026-12-11 | Analisis mendalam dilakukan, laporan dibuat |

## Catatan Teknis Penting

### Mengapa Polimorfik?
Payload `SettingsDatabase.db-shm.exe` memiliki hash berbeda setiap instance. Ini menunjukkan:
- **Server-side polymorphism** — payload di-generate ulang oleh C2 sebelum dikirim, ATAU
- **Runtime packing** — dropper (Is.dlL) me-repack payload menggunakan key berbeda setiap kali

Ini yang menyebabkan scanner berbasis signature saja tidak efektif, dan mengapa ESET **Advanced Memory Scanner** (berbasis perilaku di memori) yang akhirnya mendeteksi.

### Mengapa Berhenti Setelah 17 Menit?
Kemungkinan:
1. Dropper/launcher habis retry limit
2. Service induk dimatikan oleh Windows/ESET
3. Threat actor "mundur" setelah deteksi berulang
4. Mechanism timeout bawaan malware
