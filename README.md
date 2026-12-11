# 🦠 Win32/Valley.A — Threat Intelligence Repository

> **⚠️ WARNING / PERINGATAN**
> 
> Repository ini berisi sampel malware, IOC, dan artefak forensik untuk tujuan **penelitian keamanan siber** semata.
> Semua konten hanya boleh digunakan oleh profesional keamanan siber yang berwenang di lingkungan terisolasi.
> **DILARANG** menggunakan konten ini untuk aktivitas ilegal atau merugikan pihak lain.
> 
> This repository contains malware samples, IOCs, and forensic artifacts for **cybersecurity research purposes only**.
> All content must only be used by authorized security professionals in isolated environments.

---

## 📋 Ringkasan

| Atribut | Detail |
|---|---|
| **Nama Malware** | Win32/Valley.A |
| **Klasifikasi** | Multi-stage Loader / Backdoor / Dropper |
| **Tanggal Ditemukan** | 30 Oktober 2026 |
| **Tanggal Analisis** | 11 Desember 2026 |
| **Vektor Awal** | Email Phishing (Spearphishing Attachment) |
| **Target** | Organisasi keuangan/akuntansi di Indonesia |
| **Teknik Utama** | DLL Side-Loading, VHD MOTW Bypass, Polymorphic Payload |
| **Atribusi (tentatif)** | China-nexus Threat Actor |
| **Tingkat Keparahan** | 🔴 TINGGI |

## 📁 Struktur Repository

```
.
├── README.md                    # Dokumen ini
├── samples/                     # Sampel malware (password-protected)
│   ├── Rekonsiliasi_Akun_MALWARE.zip   # ZIP asli (pw: infected)
│   └── README.md
├── iocs/                        # Indicators of Compromise
│   ├── hashes.csv               # SHA-256 & SHA-1 semua file terkait
│   ├── iocs.json                # IOC dalam format JSON (STIX-compatible)
│   └── behavioral_iocs.md       # Pola perilaku & artefak sistem
├── yara/                        # YARA detection rules
│   └── win32_valley_a.yar
├── report/                      # Laporan analisis lengkap
│   └── Malware_Analysis_Report_Win32-Valley.A.md
├── scripts/                     # Script bantu (verifikasi, hunting)
│   └── verify_endpoint.ps1
└── docs/                        # Dokumentasi tambahan
    └── attack_chain.md
```

## 🔗 Referensi Cepat

- **ESET Threat Name:** `Win32/Valley.A`
- **ESET Incident ID:** `d9ee6c06-8045-40c9-94c8-02e76c990aca`
- **SHA-256 Sample Utama:** `633cb7b5381b494f89d9c7bd538d941c9d35e2ca7ffbb23865852b03644d050f`
- **MITRE ATT&CK:** T1566.001, T1553.005, T1574.002, T1543.003, T1055, T1027

## 🛡️ Detection

Terdeteksi oleh **ESET Advanced Memory Scanner** sebagai `Win32/Valley.A`.
Payload bersifat polimorfik — deteksi berbasis hash tidak efektif.
Gunakan YARA rule di folder `/yara/` untuk hunting berbasis perilaku.

## 📬 Kontribusi & Kontak

Jika Anda memiliki sampel tambahan, IOC terkait, atau temuan baru mengenai malware ini,
silakan buka Issue atau Pull Request.

---

*Dibuat untuk keperluan penelitian keamanan siber. Gunakan secara bertanggung jawab.*
