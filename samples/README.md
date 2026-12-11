# Sampel Malware

> ⚠️ Semua file di direktori ini adalah **malware aktif**.
> Hanya buka di lingkungan sandbox/VM yang terisolasi dari jaringan.

## Password Ekstraksi

Semua arsip diproteksi dengan password: **`infected`**

## Daftar Sampel

| Nama File | Deskripsi | Password |
|---|---|---|
| `Rekonsiliasi_Akun_MALWARE.zip` | Arsip ZIP asli yang dikirimkan via phishing, berisi `Memeriksa.vhd` | `infected` |

## Isi `Rekonsiliasi_Akun_MALWARE.zip`

Setelah diekstrak, akan berisi:

| File | SHA-256 | Keterangan |
|---|---|---|
| `Rekonsiliasi Akun.zip` | `be0d1a232a593f6e6020fcc122663966b79819c139ab00f3513af45c8222057a` | ZIP phishing asli |

### Isi `Memeriksa.vhd` (di dalam ZIP)

| File | SHA-256 | Keterangan |
|---|---|---|
| `B12301230102092.exe` | `019d3ee00b5bdd92618659e6ee0ab8388930be361a5ba30fcb150b1b4f8b0351` | SETTINGM.exe (legitimate, disalahgunakan) |
| `Is.dlL` | `633cb7b5381b494f89d9c7bd538d941c9d35e2ca7ffbb23865852b03644d050f` | **Payload utama** Win32/Valley.A |
| `tzres.dll` | `33a382f208cc5ba6d0d3eb7cd9ee420af61c01625fd6ed74acde1b165ab7f25e` | Decoy DLL |

## Cara Analisis yang Aman

```bash
# 1. Gunakan VM terisolasi (snapshot clean state dulu)
# 2. Nonaktifkan network adapter VM
# 3. Ekstrak dengan password "infected"
unzip -P infected Rekonsiliasi_Akun_MALWARE.zip

# 4. Verifikasi hash sebelum analisis
sha256sum "Rekonsiliasi Akun.zip"
# Expected: be0d1a232a593f6e6020fcc122663966b79819c139ab00f3513af45c8222057a

# 5. JANGAN jalankan file apapun di luar sandbox
```
