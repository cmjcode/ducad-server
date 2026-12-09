//! Gerbang verifikasi ter-hosting: `POST /api/v1/verify`.
//!
//! Server TIDAK menautkan crate editor (lihat catatan di `Cargo.toml`): ia
//! menjalankan binari `ducad-cli verify` sebagai proses terpisah dengan batas
//! waktu, environment kosong, dan folder sementara yang dihapus setelahnya.
//! Laporan yang dikembalikan identik dengan `ducad-cli verify` lokal
//! (`ducad-editor/docs/VERIFY.md`).
//!
//! Berkas part TIDAK disimpan; yang dicatat per run hanya nama berkas,
//! SHA-256, verdict, dan durasi (`verify_runs`) untuk kuota dan audit.
//!
//! Logika yang bisa diuji tanpa proses/basis data ada di modul ini.

pub mod handler;

use crate::tier::{MIB, Tier};

/// Batas isi spec (`*.verify.json`).
pub const MAX_SPEC_BYTES: usize = 1024 * 1024;

/// Panjang nama berkas maksimum setelah sanitasi (karakter ASCII).
pub const MAX_NAME_CHARS: usize = 100;

/// Ekstensi part yang diterima, huruf kecil. `.json` saja tidak diterima.
const PART_EXTENSIONS: &[&str] = &[".step", ".stp", ".ops.json", ".ducad"];

/// Konfigurasi layanan verify (env `VERIFY_*`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyConfig {
    /// Path binari `ducad-cli` (default dicari di `PATH`).
    pub cli_path: String,
    /// Run per bulan kalender (jam basis data) untuk akun Free.
    pub runs_free: u64,
    /// Run per bulan untuk akun Pro.
    pub runs_pro: u64,
    /// Batas satu berkas part/baseline.
    pub max_file_bytes: u64,
    /// Batas waktu satu run (diteruskan ke `--timeout`).
    pub timeout_secs: u64,
    /// Run yang boleh berjalan bersamaan (CPU).
    pub concurrency: usize,
    /// Kunci Ed25519 layanan (`ducad-cli keygen`); bila ada, setiap laporan
    /// ditandatangani sehingga pihak ketiga bisa memeriksa bahwa laporan
    /// berasal dari layanan ini.
    pub sign_key_path: Option<String>,
}

impl Default for VerifyConfig {
    fn default() -> Self {
        VerifyConfig {
            cli_path: "ducad-cli".to_string(),
            runs_free: 50,
            runs_pro: 2000,
            max_file_bytes: 20 * MIB,
            timeout_secs: 120,
            concurrency: 2,
            sign_key_path: None,
        }
    }
}

impl VerifyConfig {
    pub fn runs_for(&self, tier: Tier) -> u64 {
        match tier {
            Tier::Free => self.runs_free,
            Tier::Pro => self.runs_pro,
        }
    }

    /// Batas body router: part + baseline + spec + ruang header multipart,
    /// supaya berkas yang sedikit kebesaran dijawab handler dengan JSON
    /// `file_too_large`, bukan 413 kosong.
    pub fn body_limit(&self) -> usize {
        usize::try_from(self.max_file_bytes)
            .unwrap_or(usize::MAX / 4)
            .saturating_mul(2)
            .saturating_add(MAX_SPEC_BYTES)
            .saturating_add(256 * 1024)
    }
}

/// Nama berkas yang aman ditulis ke folder sementara dan tetap bermakna di
/// laporan (laporan mencatat nama berkas, bukan path). Hanya nama dasar;
/// karakter selain `[A-Za-z0-9._-]` menjadi `_`; harus berekstensi part yang
/// didukung.
pub fn sanitize_part_name(raw: &str) -> Result<String, &'static str> {
    let base = raw.rsplit(['/', '\\']).next().unwrap_or("").trim();
    let mut name: String = base
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    while name.starts_with('.') {
        name.remove(0);
    }
    let lower = name.to_ascii_lowercase();
    let Some(ext) = PART_EXTENSIONS.iter().find(|e| lower.ends_with(**e)) else {
        return Err("Berkas part harus .step, .stp, .ops.json, atau .ducad");
    };
    if name.len() <= ext.len() {
        return Err("Nama berkas part kosong");
    }
    if name.len() > MAX_NAME_CHARS {
        let tail = name[name.len() - ext.len()..].to_string();
        name.truncate(MAX_NAME_CHARS - ext.len());
        name.push_str(&tail);
    }
    Ok(name)
}

/// Hasil proses `ducad-cli verify` menurut kode keluarnya, bila laporan
/// tidak ada. Bila `verify-report.json` tertulis, laporan itulah hasilnya
/// (kode 0, 3, dan 1 = part tak termuat).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CliFailure {
    /// Kode 2: argumen/spec salah → 400.
    Usage,
    /// Kode 5 atau batas waktu luar terlampaui → 422 `verify_timeout`.
    Timeout,
    /// Selain itu (crash, binari hilang) → 500.
    Internal,
}

pub fn classify_exit(code: Option<i32>) -> CliFailure {
    match code {
        Some(2) => CliFailure::Usage,
        Some(5) => CliFailure::Timeout,
        _ => CliFailure::Internal,
    }
}

/// Pesan stderr CLI untuk pengguna: tanpa path folder sementara server,
/// paling banyak tiga baris dan 500 karakter.
pub fn scrub_stderr(stderr: &str, work_dir: &str) -> String {
    let cleaned = if work_dir.is_empty() {
        stderr.to_string()
    } else {
        stderr.replace(work_dir, "")
    };
    let text = cleaned
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .take(3)
        .collect::<Vec<_>>()
        .join(" ");
    let text = text
        .strip_prefix("ducad-cli: ")
        .unwrap_or(&text)
        .to_string();
    text.chars().take(500).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nama_part_dibersihkan_tetapi_bermakna() {
        assert_eq!(sanitize_part_name("bracket.step").unwrap(), "bracket.step");
        assert_eq!(sanitize_part_name("Rev B.STP").unwrap(), "Rev_B.STP");
        assert_eq!(
            sanitize_part_name("C:\\work\\plate.ops.json").unwrap(),
            "plate.ops.json"
        );
        assert_eq!(sanitize_part_name("../../etc/x.ducad").unwrap(), "x.ducad");
        assert_eq!(
            sanitize_part_name("flensa ø20.step").unwrap(),
            "flensa__20.step"
        );
        assert_eq!(sanitize_part_name(".hidden.step").unwrap(), "hidden.step");
    }

    #[test]
    fn ekstensi_tak_didukung_ditolak() {
        assert!(sanitize_part_name("part.json").is_err());
        assert!(sanitize_part_name("part.iges").is_err());
        assert!(sanitize_part_name("part").is_err());
        assert!(sanitize_part_name(".step").is_err());
        assert!(sanitize_part_name("").is_err());
    }

    #[test]
    fn nama_panjang_dipotong_dengan_ekstensi_utuh() {
        let long = format!("{}.ops.json", "a".repeat(300));
        let name = sanitize_part_name(&long).unwrap();
        assert_eq!(name.len(), MAX_NAME_CHARS);
        assert!(name.ends_with(".ops.json"));
    }

    #[test]
    fn kode_keluar_dipetakan() {
        assert_eq!(classify_exit(Some(2)), CliFailure::Usage);
        assert_eq!(classify_exit(Some(5)), CliFailure::Timeout);
        assert_eq!(classify_exit(Some(101)), CliFailure::Internal);
        assert_eq!(classify_exit(None), CliFailure::Internal);
    }

    #[test]
    fn stderr_tanpa_path_server() {
        let msg = "ducad-cli: verify spec is not valid at /tmp/ducad-verify-1/in/spec.verify.json\n\nmore\nmore2\nmore3";
        let s = scrub_stderr(msg, "/tmp/ducad-verify-1/");
        assert_eq!(
            s,
            "verify spec is not valid at in/spec.verify.json more more2"
        );
        assert!(!s.contains("/tmp"));
        assert!(scrub_stderr(&"x".repeat(2000), "").len() <= 500);
    }

    #[test]
    fn kuota_dan_batas_body() {
        let c = VerifyConfig::default();
        assert_eq!(c.runs_for(Tier::Free), 50);
        assert_eq!(c.runs_for(Tier::Pro), 2000);
        assert_eq!(
            c.body_limit(),
            2 * 20 * 1024 * 1024 + MAX_SPEC_BYTES + 256 * 1024
        );
    }
}
