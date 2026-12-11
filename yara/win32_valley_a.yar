/*
   YARA Rules — Win32/Valley.A
   Author: Internal Security Team
   Date: 2026-12-11
   Description: Detection rules for Win32/Valley.A malware family
                observed in Indonesian financial sector phishing campaign
   Reference: ESET Incident ID d9ee6c06-8045-40c9-94c8-02e76c990aca
   TLP: WHITE
*/

import "pe"
import "hash"

// ─────────────────────────────────────────────────────────
// Rule 1: Deteksi payload utama Is.dlL berdasarkan karakteristik unik
// ─────────────────────────────────────────────────────────
rule Win32_Valley_A_Primary_Payload
{
    meta:
        description     = "Detects Win32/Valley.A primary DLL payload (Is.dlL)"
        author          = "Internal Security Team"
        date            = "2026-12-11"
        malware_family  = "Win32/Valley.A"
        hash_sha256     = "633cb7b5381b494f89d9c7bd538d941c9d35e2ca7ffbb23865852b03644d050f"
        tlp             = "WHITE"
        confidence      = "HIGH"

    strings:
        // Semua export menuju alamat yang sama — tanda dispatcher terobfuskasi
        $export1 = "is_get_default_setting_info" ascii
        $export2 = "is_get_setting_info" ascii
        $export3 = "is_set_setting_info" ascii

        // PDB path tertanam — unik untuk sampel ini
        $pdb = "MSEdgeWebView.pdb" ascii

        // String registry key fileless payload
        $reg_fileless = "Console\\0" wide

        // String pembangunan KERNEL32 karakter per karakter (anti string scanning)
        $k32_build_1 = "K\x00E\x00R\x00N\x00E\x00L\x00" wide
        $k32_build_2 = "VirtualAllocEx" ascii

        // Nama process stage-2 menyamar sebagai SQLite WAL
        $stage2_name = "SettingsDatabase.db-shm" wide

    condition:
        uint16(0) == 0x5A4D and                 // MZ header
        pe.is_dll() and
        pe.machine == pe.MACHINE_I386 and
        filesize > 3MB and filesize < 6MB and
        (
            (all of ($export*) and $pdb) or
            ($reg_fileless and $k32_build_2) or
            ($stage2_name)
        )
}

// ─────────────────────────────────────────────────────────
// Rule 2: Deteksi teknik DLL sideloading dengan SETTINGM.exe
// ─────────────────────────────────────────────────────────
rule Win32_Valley_A_SideLoading_Host
{
    meta:
        description     = "Detects SETTINGM.exe used as DLL side-loading host for Win32/Valley.A"
        author          = "Internal Security Team"
        date            = "2026-12-11"
        malware_family  = "Win32/Valley.A"
        hash_sha256     = "019d3ee00b5bdd92618659e6ee0ab8388930be361a5ba30fcb150b1b4f8b0351"
        note            = "Binary itself is legitimate — flag only if found with Is.dlL in same directory"
        tlp             = "WHITE"
        confidence      = "MEDIUM"

    strings:
        $original_name  = "SETTINGM.exe" wide
        $product_name   = "Menksoft Mongolian Input Method" wide
        $import_evil1   = "is_get_default_setting_info" ascii
        $import_evil2   = "is_get_setting_info" ascii
        $import_evil3   = "is_set_setting_info" ascii

    condition:
        uint16(0) == 0x5A4D and
        not pe.is_dll() and
        pe.machine == pe.MACHINE_I386 and
        filesize > 300KB and filesize < 500KB and
        $original_name and
        all of ($import_evil*)
}

// ─────────────────────────────────────────────────────────
// Rule 3: Deteksi VHD container phishing (generic)
// ─────────────────────────────────────────────────────────
rule Win32_Valley_A_VHD_Container
{
    meta:
        description     = "Detects VHD container used in Win32/Valley.A phishing campaign"
        author          = "Internal Security Team"
        date            = "2026-12-11"
        malware_family  = "Win32/Valley.A"
        tlp             = "WHITE"
        confidence      = "LOW"

    strings:
        // VHD footer signature "conectix"
        $vhd_magic = { 63 6F 6E 65 63 74 69 78 }

        // Creator string "win " (Windows VHD creator)
        $vhd_creator = { 77 69 6E 20 }

    condition:
        // VHD: magic di offset 0 (fixed/dynamic header) atau near end (footer)
        $vhd_magic at 0 and
        $vhd_creator and
        filesize > 1MB
}

// ─────────────────────────────────────────────────────────
// Rule 4: Deteksi perilaku injeksi proses + string anti-analisis
// ─────────────────────────────────────────────────────────
rule Win32_Valley_A_Injection_Behavior
{
    meta:
        description     = "Detects process injection behavior pattern used by Win32/Valley.A"
        author          = "Internal Security Team"
        date            = "2026-12-11"
        malware_family  = "Win32/Valley.A"
        tlp             = "WHITE"
        confidence      = "MEDIUM"

    strings:
        // API resolution manual via GetProcAddress (bypass import scanning)
        $api1 = "VirtualAllocEx" ascii
        $api2 = "WriteProcessMemory" ascii
        $api3 = "GetProcAddress" ascii
        $api4 = "LoadLibraryW" ascii

        // String registry fileless
        $reg1 = "Console\\0" wide

        // Service creation
        $svc1 = "CreateServiceW" ascii
        $svc2 = "OpenSCManagerW" ascii

        // Anti-analysis: string dibangun per karakter
        $k32_1 = { 4B 00 00 00 45 00 00 00 52 00 00 00 }     // K.E.R. (wide, 4-byte spacing variant)

    condition:
        uint16(0) == 0x5A4D and
        (
            (all of ($api*) and $reg1) or
            (all of ($svc*) and all of ($api*))
        )
}

// ─────────────────────────────────────────────────────────
// Rule 5: Deteksi pola penamaan file ZIP phishing Indonesia
// ─────────────────────────────────────────────────────────
rule Win32_Valley_A_Phishing_ZIP_Lure
{
    meta:
        description     = "Detects ZIP phishing lure used in Win32/Valley.A campaign targeting Indonesian financial sector"
        author          = "Internal Security Team"
        date            = "2026-12-11"
        malware_family  = "Win32/Valley.A"
        tlp             = "WHITE"
        confidence      = "LOW"
        note            = "Low confidence — based on filename pattern only. Use as hunting rule."

    strings:
        // ZIP local file header
        $zip_magic = { 50 4B 03 04 }

        // Nama file VHD di dalam ZIP (lowercase atau mixed)
        $vhd_in_zip_1 = "Memeriksa.vhd" ascii nocase
        $vhd_in_zip_2 = "Memeriksa.vhd" wide nocase

    condition:
        $zip_magic at 0 and
        any of ($vhd_in_zip*)
}
