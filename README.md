# 🦠 Win32/Valley.A — Threat Intelligence Repository

> **⚠️ WARNING / PERINGATAN**
>
> Repository ini berisi sampel malware, IOC, dan artefak forensik untuk tujuan **penelitian keamanan siber** semata.
> Semua konten **hanya boleh digunakan** oleh profesional keamanan siber yang berwenang di lingkungan terisolasi.
> **DILARANG** menggunakan konten ini untuk aktivitas ilegal atau merugikan pihak lain.
>
> This repository contains malware samples, IOCs, and forensic artifacts for **cybersecurity research purposes only**.
> All content must only be used by authorized security professionals in isolated environments.

---

## 📋 Ringkasan Malware

| Atribut | Detail |
|---|---|
| **Nama Deteksi** | Win32/Valley.A |
| **Klasifikasi** | Multi-stage Loader · Backdoor · Dropper |
| **Tanggal Ditemukan** | Oktober 2026 |
| **Tanggal Analisis** | 11 Desember 2026 |
| **Vektor Awal** | Spearphishing Email (lampiran ZIP) |
| **Target** | Sektor keuangan & akuntansi — Indonesia |
| **Teknik Utama** | DLL Side-Loading · VHD MOTW Bypass · Polymorphic Payload · Fileless Persistence |
| **Atribusi** | China-nexus Threat Actor *(tentatif)* |
| **Tingkat Keparahan** | 🔴 HIGH |
| **TLP** | TLP:WHITE |

---

## 🗂️ Struktur Repository

```
win32-valley-a-ioc/
│
├── 📄 README.md                          ← Dokumen ini
│
├── 📁 report/
│   └── Win32-Valley-A_Threat_Advisory.md ← Threat advisory publik (cara kerja & dampak)
│
├── 📁 iocs/
│   ├── hashes.csv                        ← 30+ hash SHA-256/SHA-1 (CSV)
│   └── iocs.json                         ← IOC lengkap format JSON
│
├── 📁 yara/
│   └── win32_valley_a.yar                ← 5 YARA detection rules
│
├── 📁 scripts/
│   └── verify_endpoint.ps1               ← PowerShell — cek artefak di endpoint
│
├── 📁 docs/
│   └── attack_chain.md                   ← Diagram rantai serangan + timeline
│
└── 📁 samples/
    ├── README.md                         ← Instruksi penggunaan aman
    └── Rekonsiliasi_Akun_MALWARE.zip     ← Sampel (password: infected)
```

---

## 🔍 Cara Kerja Singkat

Win32/Valley.A dikirimkan melalui **email phishing** bertema dokumen keuangan. File ZIP berisi sebuah **Virtual Hard Disk (VHD)** — bukan dokumen biasa. Teknik ini dipakai untuk melewati peringatan keamanan Windows (Mark-of-the-Web).

Di dalam VHD terdapat binary legitimate yang **bertanda tangan digital sah** dari vendor resmi. Ketika dijalankan, binary tersebut secara otomatis memuat **DLL jahat** yang ada di direktori yang sama — teknik yang dikenal sebagai **DLL Side-Loading**.

Jika berhasil berjalan, malware akan:

```
1. Menyembunyikan diri  →  string dibangun runtime, noise padding 4MB, export palsu
2. Menanam persistensi  →  Windows Service (auto-start) + payload fileless di registry
3. Injeksi ke proses    →  menyuntik kode ke proses Windows yang sah
4. Jalankan stage-2     →  payload polimorfik (hash berbeda tiap instance)
5. Hubungi C2           →  beacon ke server penyerang, terima perintah, kirim data
```

> 📄 Penjelasan lengkap ada di [`report/Win32-Valley-A_Threat_Advisory.md`](report/Win32-Valley-A_Threat_Advisory.md)

---

## 🔑 IOC Utama

### Hash File Berbahaya

| File | SHA-256 | Peran |
|---|---|---|
| `Rekonsiliasi Akun.zip` | `be0d1a232a593f6e...2057a` | Delivery (phishing archive) |
| `Is.dlL` | `633cb7b5381b494f...d050f` | **Payload utama** Win32/Valley.A |
| `B12301230102092.exe` | `019d3ee00b5bdd92...8b0351` | Host legitimate (disalahgunakan) |

> Stage-2 payload (`SettingsDatabase.db-shm.exe`) bersifat **polimorfik** — 26 hash unik berbeda terdokumentasi. Daftar lengkap ada di [`iocs/hashes.csv`](iocs/hashes.csv) dan [`iocs/iocs.json`](iocs/iocs.json).

### Artefak Sistem (Registry)

```
HKCU\Console\0          ← Fileless payload storage (data biner tak wajar)
HKCU\...\Run\*          ← Autorun persistence entry
HKLM\...\Services\*     ← Windows Service (AutoStart, nama acak)
```

### Proses Mencurigakan

```
SettingsDatabase.db-shm.exe   ← Stage-2 payload (menyamar sebagai file SQLite)
B12301230102092.exe            ← SETTINGM.exe yang di-rename (host sideloading)
```

---

## 🛡️ Deteksi

### YARA Rules

Tersedia di [`yara/win32_valley_a.yar`](yara/win32_valley_a.yar) — **5 rules** berbasis karakteristik dan perilaku, bukan hash:

| Rule | Deskripsi | Confidence |
|---|---|---|
| `Win32_Valley_A_Primary_Payload` | Deteksi `Is.dlL` berdasarkan export & PDB unik | HIGH |
| `Win32_Valley_A_SideLoading_Host` | Deteksi SETTINGM.exe yang disalahgunakan | MEDIUM |
| `Win32_Valley_A_VHD_Container` | Deteksi VHD container phishing | LOW |
| `Win32_Valley_A_Injection_Behavior` | Deteksi pola API injection + fileless | MEDIUM |
| `Win32_Valley_A_Phishing_ZIP_Lure` | Deteksi ZIP berisi VHD (hunting rule) | LOW |

```bash
# Cara pakai
yara -r yara/win32_valley_a.yar /path/to/scan/
```

### Verifikasi Endpoint (PowerShell)

```powershell
# Jalankan sebagai Administrator di endpoint yang dicurigai
.\scripts\verify_endpoint.ps1
```

Script akan mengecek secara otomatis:
- Registry fileless payload (`HKCU\Console\0`)
- Service baru yang terinstal (Event ID 7045)
- Scheduled Task mencurigakan
- Prefetch / jejak eksekusi binary
- Proses yang sedang berjalan
- Autorun registry keys
- File malware di direktori umum

---

## 🗺️ MITRE ATT&CK Coverage

| Taktik | ID | Teknik |
|---|---|---|
| Initial Access | T1566.001 | Spearphishing Attachment |
| Defense Evasion | T1553.005 | Mark-of-the-Web Bypass |
| Defense Evasion | T1574.002 | DLL Side-Loading |
| Defense Evasion | T1027.001 | Binary Padding |
| Defense Evasion | T1027 | Obfuscated Files or Information |
| Defense Evasion | T1036.005 | Masquerading |
| Defense Evasion | T1112 | Modify Registry |
| Persistence | T1543.003 | Windows Service |
| Persistence | T1547.001 | Registry Run Keys |
| Execution | T1129 | Shared Modules |
| Defense Evasion | T1055 | Process Injection |
| Collection | T1056 | Input Capture (keylogger) |
| Command & Control | T1573 | Encrypted Channel |
| Command & Control | T1105 | Ingress Tool Transfer |

---

## 📁 Detail File

### [`report/Win32-Valley-A_Threat_Advisory.md`](report/Win32-Valley-A_Threat_Advisory.md)
Threat advisory publik **TLP:WHITE**. Menjelaskan:
- Bagaimana malware masuk ke sistem
- Apa yang akan terjadi jika berjalan tanpa hambatan
- Mengapa sulit dideteksi oleh solusi keamanan konvensional
- Cara mendeteksi, mencegah, dan merespons insiden
- Cocok untuk: SOC analyst, blue team, IT admin, awareness training

### [`iocs/hashes.csv`](iocs/hashes.csv)
CSV berisi seluruh hash yang diketahui — format mudah diimport ke SIEM, EDR, atau platform TI. Kolom: `filename, sha256, sha1, md5, type, category, notes`.

### [`iocs/iocs.json`](iocs/iocs.json)
IOC lengkap dalam format JSON terstruktur, mencakup:
- Detail file (hash, ukuran, tanggal kompilasi, signing info)
- 26 hash stage-2 polimorfik
- Artefak registry
- Pola proses
- Mapping MITRE ATT&CK

### [`yara/win32_valley_a.yar`](yara/win32_valley_a.yar)
5 YARA rules siap pakai. Berbasis karakteristik binary dan perilaku — efektif meski payload polimorfik mengubah hash-nya.

### [`scripts/verify_endpoint.ps1`](scripts/verify_endpoint.ps1)
Script PowerShell untuk IR (Incident Response) awal. Jalankan di endpoint yang dicurigai untuk inventarisasi artefak secara otomatis. Output: laporan teks + indikasi risk level (CLEAN / MEDIUM / HIGH).

### [`docs/attack_chain.md`](docs/attack_chain.md)
Diagram lengkap rantai serangan dari email phishing hingga C2 beacon, dilengkapi timeline kronologis kejadian dan catatan teknis.

### [`samples/`](samples/)
Sampel malware yang diproteksi password. **Password: `infected`**
> ⚠️ Hanya buka di sandbox/VM yang terisolasi dari jaringan.

---

## ⚡ Quick Reference untuk SOC

```
Threat Name   : Win32/Valley.A
Delivery      : ZIP email attachment → VHD container
Execution     : DLL Side-Loading (legitimate signed binary)
Persistence   : Windows Service + Fileless (HKCU\Console\0)
Evasion       : Polymorphic · Fileless · MOTW bypass · Signed binary
Capability    : Keylog · C2 · Process injection · Downloader
Detection     : ESET AMS · YARA behavioral rules (non-hash)
Key IOC       : SettingsDatabase.db-shm.exe (process name)
               HKCU\Console\0 (registry key with binary data)
               Event ID 7045 (new service installed)
```

---

## 📚 Referensi

- [MITRE ATT&CK — T1574.002: DLL Side-Loading](https://attack.mitre.org/techniques/T1574/002/)
- [MITRE ATT&CK — T1553.005: Mark-of-the-Web Bypass](https://attack.mitre.org/techniques/T1553/005/)
- [MITRE ATT&CK — T1543.003: Windows Service](https://attack.mitre.org/techniques/T1543/003/)
- [ESET Research: China-Aligned Group Abuses Sogou Input Method (Nov 2026)](https://www.eset.com/int/about/newsroom/research-news/)
- [Virus Bulletin: Side-loading is not dead — the Chinese and Korean way (2023)](https://www.virusbulletin.com/)
- [Group-IB: Hunting Rituals #1 — DLL Side-Loading](https://www.group-ib.com/blog/hunting-rituals-dll-side-loading/)

---

## 🤝 Kontribusi

Jika Anda memiliki:
- Sampel tambahan dari kampanye yang sama
- IOC atau hash baru yang belum terdaftar
- YARA rule yang lebih baik
- Temuan analisis lanjutan (C2 domain, decrypted payload, dsb.)

Silakan buka **Issue** atau **Pull Request**. Semua kontribusi harus menyertakan konteks temuan dan tidak menyebutkan informasi yang dapat mengidentifikasi korban.

---

*Repository ini dibuat untuk keperluan penelitian dan pertahanan keamanan siber.*
*Konten TLP:WHITE — bebas disebarkan untuk tujuan defensif.*
*Gunakan secara bertanggung jawab.*
