# Threat Advisory — Win32/Valley.A
**Klasifikasi:** TLP:WHITE — Boleh disebarkan bebas  
**Tanggal:** 11 Desember 2026  
**Versi:** 1.0  
**Severity:** 🔴 HIGH  

---

## Tentang Dokumen Ini

Dokumen ini adalah **threat advisory publik** yang menjelaskan cara kerja malware **Win32/Valley.A** secara teknis — mulai dari bagaimana ia masuk ke sistem korban, apa yang akan dilakukannya jika berhasil berjalan penuh, hingga bagaimana cara mendeteksi dan mencegahnya.

Tujuan dokumen ini adalah untuk membantu **tim keamanan, SOC analyst, dan IT administrator** memahami ancaman ini agar dapat mengambil langkah perlindungan yang tepat.

---

## 1. Gambaran Umum

**Win32/Valley.A** adalah malware kelas **multi-stage loader dan backdoor** yang didistribusikan melalui kampanye **spearphishing** bertarget, terutama menyasar organisasi di sektor keuangan dan akuntansi di Indonesia. Malware ini pertama kali terdeteksi pada Oktober 2026 oleh ESET Advanced Memory Scanner.

Yang membuat malware ini berbahaya bukan sekadar kemampuannya, melainkan **cara ia bersembunyi**:

- Bersembunyi di balik binary legitimate yang bertanda tangan digital sah
- Menyimpan payload di dalam registry (bukan di file) sehingga tidak terlihat di disk
- Mengubah wajahnya (hash berbeda) setiap kali dieksekusi ulang
- Mengemas dirinya dalam container VHD untuk mengelabui peringatan keamanan Windows

---

## 2. Bagaimana Malware Ini Masuk

### Tahap 1 — Email Phishing

Korban menerima email yang tampak seperti korespondensi bisnis resmi, dengan lampiran berupa file ZIP. Nama file dirancang semirip mungkin dengan dokumen yang diharapkan penerima — misalnya berkaitan dengan rekonsiliasi keuangan, laporan, kontrak, atau tagihan.

```
Contoh nama file yang digunakan:
  Rekonsiliasi Akun.zip
  Laporan Keuangan Q3.zip
  Invoice Oktober 2026.zip
```

Tidak ada yang mencurigakan dari tampilan email atau nama file — inilah yang membuat banyak korban terkecoh.

### Tahap 2 — File ZIP Berisi Virtual Hard Disk (VHD)

Di dalam ZIP bukan dokumen Word atau PDF, melainkan file **`.vhd`** (Virtual Hard Disk). Teknik ini dipakai karena alasan yang sangat spesifik:

> Ketika seseorang mengunduh file dari internet dan mengekstraknya, Windows secara normal akan menandai file tersebut dengan **Mark-of-the-Web (MOTW)** — sebuah flag yang memicu dialog peringatan SmartScreen setiap kali file dicoba dijalankan.

> Namun file yang berada **di dalam** sebuah VHD yang di-mount **tidak mendapatkan flag ini**. Akibatnya, ketika korban membuka VHD dan menjalankan file di dalamnya, **tidak ada peringatan SmartScreen sama sekali** — Windows memperlakukannya seolah file lokal yang aman.

Inilah alasan utama pelaku memilih VHD sebagai kontainer, bukan ZIP biasa.

### Tahap 3 — Korban Membuka File "Executable" di Dalam VHD

Di dalam VHD, korban akan menemukan file yang namanya menyerupai nomor dokumen atau referensi transaksi — bukan nama yang jelas-jelas mencurigakan seperti `malware.exe`. Saat diklik, file tersebut adalah binary yang **sepenuhnya sah dan bertanda tangan digital resmi** dari vendor perangkat lunak yang legitimate.

Di sinilah teknik inti bekerja: **DLL Side-Loading**.

---

## 3. Teknik Utama — DLL Side-Loading

### Bagaimana Cara Kerjanya?

Ketika sebuah aplikasi Windows dijalankan, sistem akan mencari file DLL yang dibutuhkannya. Urutan pencariannya adalah: **direktori yang sama dengan executable** terlebih dahulu, baru kemudian folder sistem Windows.

Penyerang memanfaatkan ini dengan cara:

1. Menaruh binary legitimate (misalnya SETTINGM.exe dari vendor resmi) di dalam VHD
2. Menaruh DLL jahat bernama `Is.dlL` di **direktori yang sama**
3. Karena Windows tidak membedakan huruf besar-kecil (case-insensitive), `Is.dlL` dibaca sama dengan `Is.dll` yang seharusnya dicari oleh SETTINGM.exe
4. Saat SETTINGM.exe dijalankan, ia **secara otomatis memuat** `Is.dlL` yang jahat
5. Proses yang terlihat di Task Manager adalah SETTINGM.exe — binary sah dengan tanda tangan digital — bukan nama mencurigakan

**Efeknya:** Solusi keamanan yang mengandalkan whitelist atau kepercayaan pada tanda tangan digital akan membiarkan proses ini berjalan.

```
[Korban klik SETTINGM.exe]
         ↓
[Windows cari Is.dll → ketemu Is.dlL di folder yang sama]
         ↓
[Is.dlL dimuat oleh proses SETTINGM.exe yang terpercaya]
         ↓
[Kode jahat berjalan di bawah kedok proses legitimate]
```

---

## 4. Apa yang Terjadi Jika Berhasil Berjalan Penuh

Jika tidak ada yang memblokir, inilah yang akan dilakukan Win32/Valley.A secara berurutan setelah berhasil dijalankan:

### 4.1 Menyembunyikan Diri (Anti-Analysis)

Sebelum melakukan apapun yang terlihat mencurigakan, malware ini terlebih dahulu melakukan sejumlah trik untuk menyembunyikan diri dari analisis:

- **String tidak ditulis langsung** — nama API seperti "KERNEL32.dll" tidak ada dalam binary; malware membangunnya huruf per huruf saat runtime (`"K" + "E" + "R" + "N" + "E" + "L" + "3" + "2" + "." + "d" + "l" + "l"`) sehingga tidak terdeteksi oleh pemindai string statis
- **Fungsi export palsu** — semua fungsi yang "terlihat" di tabel export DLL mengarah ke satu alamat yang sama, yaitu sebuah dispatcher terobfuskasi yang tidak bisa dianalisis secara statis
- **Noise padding** — DLL berukuran 4MB berisi ribuan string, URL, dan resource dari komponen Microsoft OneDrive/Edge yang sah, sengaja dimasukkan untuk membanjiri analis dan membuat malware terlihat seperti komponen Microsoft yang legitimate

### 4.2 Menanamkan Diri (Persistence)

Langkah pertama yang dilakukan setelah berhasil masuk adalah memastikan malware tetap berjalan meski komputer di-restart. Win32/Valley.A menggunakan **dua mekanisme persistensi sekaligus**:

**Mekanisme 1 — Windows Service**

Malware mendaftarkan dirinya sebagai Windows Service dengan nama yang terlihat normal. Service ini dikonfigurasi untuk berjalan otomatis setiap kali komputer dinyalakan. Jika percobaan pertama gagal (misalnya karena service lama sedang dalam proses penghapusan), malware akan mencoba ulang hingga 3 kali dengan jeda 300 milidetik.

```
Jika komputer di-restart → Service berjalan otomatis → Malware aktif kembali
```

**Mekanisme 2 — Payload Fileless di Registry**

Ini yang lebih berbahaya. Malware menyimpan kode jahatnya bukan sebagai file di disk, melainkan sebagai **data biner di dalam registry Windows**, tepatnya di key yang menyamar sebagai pengaturan Console/Terminal biasa:

```
HKEY_CURRENT_USER\Console\0
```

Karena tidak ada file di disk, **solusi antivirus yang hanya memindai file tidak akan menemukannya**. Payload baru akan dimuat ke memori saat dibutuhkan, dieksekusi langsung, lalu tidak meninggalkan jejak di disk.

### 4.3 Menyuntikkan Kode ke Proses Lain (Process Injection)

Setelah persistensi terpasang, malware akan menyuntikkan kodenya ke dalam proses Windows yang sedang berjalan — misalnya `explorer.exe` atau `svchost.exe`. Tujuannya:

- Kode jahat berjalan di dalam proses yang terlihat normal
- Koneksi jaringan yang dilakukan tampak berasal dari proses Windows yang sah
- Lebih sulit dideteksi oleh monitoring berbasis proses

Proses injeksi dilakukan secara manual tanpa memanggil API secara langsung dari import table, sehingga pemindai yang melihat import table tidak akan curiga.

### 4.4 Menjalankan Payload Tahap Lanjutan (Stage-2)

Setelah infrastruktur di atas siap, malware menjalankan **payload tahap kedua** yang bersifat polimorfik — artinya setiap kali di-generate, ia memiliki hash/tanda tangan yang berbeda. Inilah yang dideteksi oleh ESET sebagai `SettingsDatabase.db-shm.exe`, dinamai menyerupai file database SQLite agar tidak mencurigakan.

Payload ini kemungkinan memiliki kemampuan:
- **Keylogging** — merekam ketikan keyboard (`GetAsyncKeyState` ditemukan dalam analisis)
- **Command & Control (C2)** — berkomunikasi ke server penyerang untuk menerima perintah
- **Download payload tambahan** — mengunduh tools atau malware lanjutan dari internet (`URLDownloadToFileW`)
- **Eksfiltrasi data** — mengirimkan file atau informasi dari komputer korban ke server penyerang

### 4.5 Komunikasi ke Server Penyerang (C2)

Malware ini memiliki kemampuan komunikasi jaringan via beberapa jalur (WinINet HTTP/HTTPS dan raw socket WS2_32). Sebuah thread terpisah dibuat untuk beacon — menghubungi server penyerang secara berkala untuk:

- Melaporkan bahwa infeksi berhasil
- Menerima perintah (screenshot, download file, eksekusi perintah, dll)
- Mengirimkan data yang berhasil dicuri

Alamat server C2 tidak ditemukan dalam bentuk teks biasa di dalam binary — kemungkinan tersimpan dalam bentuk terenkripsi di dalam section `.正在` yang berentropi sangat tinggi, baru didekripsi saat runtime.

### Diagram Lengkap Jika Berjalan Tanpa Hambatan

```
Malware berhasil dijalankan
         │
         ├─→ [Anti-analysis aktif]
         │       String dibangun runtime
         │       Export palsu / dispatcher
         │       Noise padding 4MB
         │
         ├─→ [Persistence terpasang]
         │       Windows Service (AutoStart)
         │       Payload fileless di HKCU\Console\0
         │
         ├─→ [Process Injection]
         │       VirtualAllocEx → memori RWX
         │       WriteProcessMemory → injeksi kode
         │       Kode berjalan di dalam proses sah
         │
         ├─→ [Stage-2 Payload aktif]
         │       SettingsDatabase.db-shm.exe (polimorfik)
         │       Keylogger aktif
         │       Screenshot (kemungkinan)
         │
         └─→ [C2 Beacon]
                 Koneksi ke server penyerang
                 Terima perintah
                 Eksfiltrasi data sensitif
                      │
                      ↓
              [Data korban di tangan penyerang]
              Kredensial, dokumen keuangan,
              komunikasi internal, dsb.
```

---

## 5. Mengapa Ini Sulit Dideteksi

| Teknik | Efek terhadap Deteksi |
|---|---|
| DLL Side-Loading via binary bertanda tangan sah | AV/EDR yang whitelist binary signed tidak akan blokir |
| VHD container | Bypass Mark-of-the-Web, tidak ada peringatan SmartScreen |
| Payload fileless di registry | AV berbasis file tidak menemukan apapun di disk |
| Polimorfik (hash berbeda tiap instance) | Blacklist hash tidak efektif |
| String dibangun char per char | Pemindai string statis tidak menemukan nama API mencurigakan |
| Noise padding 4MB komponen Microsoft | Binary tampak seperti komponen sah, entropi tersamarkan |
| Process injection | Koneksi jaringan tampak dari proses Windows yang sah |
| Section name dalam karakter Mandarin (`.正在`) | Tools forensik tertentu gagal parse dengan benar |

---

## 6. Siapa Target Utamanya

Berdasarkan analisis terhadap nama file lure, waktu kompilasi, dan teknik yang digunakan:

- **Sektor:** Keuangan, akuntansi, perbankan, perpajakan
- **Negara:** Indonesia (lure berbahasa Indonesia)
- **Profil korban:** Staf keuangan yang rutin menerima dan membuka dokumen rekonsiliasi, laporan, atau invoice
- **Metode pengiriman:** Email phishing bertarget (spearphishing) — bukan spam massal

---

## 7. Cara Mendeteksi

### 7.1 YARA Rules
Tersedia di folder `/yara/win32_valley_a.yar` dalam repository ini. Rules mencakup:
- Deteksi payload utama berdasarkan karakteristik unik (bukan hash)
- Deteksi host binary yang disalahgunakan untuk sideloading
- Deteksi VHD container phishing
- Deteksi pola perilaku injeksi proses
- Deteksi pola nama file ZIP lure

### 7.2 Tanda-Tanda Infeksi di Endpoint

Jika curiga sebuah sistem sudah terinfeksi, cari artefak berikut:

**Registry:**
```
HKEY_CURRENT_USER\Console\0
→ Jika berisi data biner besar yang tidak wajar = RED FLAG
```

**Event Log (System):**
```
Event ID 7045 = "A new service was installed"
→ Cek service yang terinstal sekitar waktu kejadian
```

**Task Manager / Process:**
```
Proses bernama: SettingsDatabase.db-shm.exe
→ Bukan proses Windows yang sah, harus segera diinvestigasi
```

**Prefetch:**
```
C:\Windows\Prefetch\SETTINGM*.pf
C:\Windows\Prefetch\SETTINGSDATABASE*.pf
→ Bukti binary pernah dieksekusi
```

### 7.3 Deteksi Jaringan

Pantau koneksi keluar yang tidak wajar dari proses-proses berikut:
- `SETTINGM.exe` atau binary dengan nama nomor acak
- `SettingsDatabase.db-shm.exe`
- Proses Windows normal (`explorer.exe`, `svchost.exe`) yang tiba-tiba melakukan koneksi ke IP/domain asing

---

## 8. Cara Mencegah

### Untuk Pengguna
- ❌ **Jangan buka file `.vhd`, `.iso`, `.img` yang diterima via email** — ini bukan format dokumen biasa
- ❌ **Jangan jalankan file executable dari dalam VHD/ISO** meski tidak ada peringatan SmartScreen
- ✅ Verifikasi pengirim email sebelum membuka lampiran apapun
- ✅ Jika ragu, hubungi pengirim melalui jalur lain (telepon/chat) untuk konfirmasi

### Untuk Tim IT / Administrator

**Blokir eksekusi dari removable/virtual drives:**
```powershell
# Via Group Policy:
# Computer Configuration → Windows Settings → Security Settings
# → Software Restriction Policies atau AppLocker
# Blokir eksekusi dari path VHD yang di-mount
```

**Blokir mounting VHD dari file yang diunduh:**
```
Group Policy → Administrative Templates → Windows Components
→ File Explorer → "Do not allow VHD files to be opened on this computer"
```

**Aktifkan Controlled Folder Access** (Windows Defender):
```powershell
Set-MpPreference -EnableControlledFolderAccess Enabled
```

**Monitor Event ID yang relevan:**
```
7045 → Service baru terinstal
4688 → Proses baru dibuat (dengan command line logging aktif)
1102 → Event log dibersihkan (tanda penutupan jejak)
```

**Blokir hash yang diketahui** (lihat `/iocs/hashes.csv`):
- Tambahkan ke blocklist EDR/AV
- Tambahkan ke SIEM sebagai alert rule
- Catatan: payload polimorfik tidak bisa diblokir via hash — gunakan YARA berbasis perilaku

### Untuk SOC / Blue Team

Buat detection rule di SIEM untuk pola berikut:
```
IF proses_induk = binary_dengan_tanda_tangan_valid
AND proses_anak = DLL dengan nama mirip DLL sistem
AND DLL dimuat dari direktori yang sama dengan binary
THEN ALERT: Possible DLL Sideloading
```

```
IF registry_write ke HKCU\Console\0
AND nilai = data biner > 1KB
THEN ALERT: Possible Fileless Payload Storage
```

---

## 9. Jika Sudah Terlanjur Terinfeksi

Langkah yang harus dilakukan **secara berurutan**:

1. **Jangan restart komputer dulu** — data forensik di memori akan hilang
2. **Isolasi dari jaringan** — cabut kabel ethernet, matikan WiFi
3. **Ambil memory dump** jika memungkinkan (untuk forensik lanjutan)
4. **Jalankan script verifikasi** (`/scripts/verify_endpoint.ps1`) untuk inventarisasi artefak
5. **Bersihkan registry** — hapus `HKCU\Console\0` jika berisi data mencurigakan
6. **Hapus service** yang terinstal oleh malware
7. **Scan penuh** menggunakan AV dengan boot-time scanner
8. **Reset semua kredensial** yang pernah digunakan di mesin tersebut
9. **Periksa mesin lain** di jaringan yang sama — cari pola lateral movement
10. **Laporkan ke BSSN/CSIRT** jika terdapat indikasi data sensitif dieksfiltrasi

---

## 10. Ringkasan Teknis Cepat (TL;DR)

```
Malware   : Win32/Valley.A
Jenis     : Multi-stage Loader + Backdoor + Dropper
Delivery  : ZIP → VHD → DLL Side-Loading
Persistence: Windows Service + Fileless Registry (HKCU\Console\0)
Evasion   : Polimorfik, fileless, signed binary abuse, MOTW bypass
Capability: Keylog, C2 beacon, process injection, file download
Target    : Sektor keuangan Indonesia
Atribusi  : China-nexus (tentatif)
Deteksi   : ESET Win32/Valley.A (Advanced Memory Scanner)
```

---

## Referensi

- MITRE ATT&CK T1574.002 — DLL Side-Loading
- MITRE ATT&CK T1553.005 — Mark-of-the-Web Bypass  
- MITRE ATT&CK T1543.003 — Windows Service Persistence
- MITRE ATT&CK T1055 — Process Injection
- ESET Research: "China-Aligned Group Abuses Sogou Input Method" (Nov 2026)
- Virus Bulletin 2023: "Side-loading is not dead: the Chinese and the Korean way"
- IOC lengkap: `/iocs/iocs.json` dan `/iocs/hashes.csv`
- YARA rules: `/yara/win32_valley_a.yar`

---

*Dokumen ini berstatus TLP:WHITE dan boleh disebarkan bebas untuk keperluan pertahanan keamanan siber.*  
*Semua analisis teknis dalam dokumen ini berdasarkan reverse engineering statis menggunakan Ghidra 12.1.4.*  
*Tidak ada sistem nyata yang digunakan untuk pengujian dinamis.*
