//! `POST /api/v1/verify`: jalankan `ducad-cli verify` untuk satu part.
//!
//! Permintaan `multipart/form-data`:
//! - `part` (wajib, berkas `.step`/`.stp`/`.ops.json`/`.ducad`),
//! - `spec` (wajib, JSON `ducad.verify/1`),
//! - `baseline` (opsional, revisi sebelumnya dengan ekstensi sama aturannya).
//!
//! Balasan 200 untuk SETIAP verdict (`pass`/`fail`/`error`): verifikasinya
//! sendiri berhasil dijalankan. Galat HTTP hanya untuk permintaan yang salah,
//! kuota, layanan sibuk/mati, dan batas waktu.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use axum::Json;
use axum::extract::multipart::MultipartRejection;
use axum::extract::{Multipart, State};
use serde::Serialize;
use serde_json::Value;

use crate::AppState;
use crate::error::{AppError, Result};
use crate::models::{ApiResponse, JwtClaims};
use crate::sync::sha256_hex;
use crate::tier::Tier;
use crate::verify::{CliFailure, MAX_SPEC_BYTES, classify_exit, sanitize_part_name, scrub_stderr};

/// Lama menunggu slot run sebelum menjawab `busy`.
const SLOT_WAIT: Duration = Duration::from_secs(30);

/// Cadangan di atas `--timeout` CLI sebelum proses dibunuh dari luar (CLI
/// sendiri keluar dengan kode 5 lebih dulu bila sehat).
const KILL_GRACE: Duration = Duration::from_secs(15);

#[derive(Debug, Serialize)]
pub struct VerifyResponse {
    /// `pass` | `fail` | `error`, sama dengan `report.verdict`.
    pub verdict: String,
    /// Laporan `ducad.verify-report/1` utuh.
    pub report: Value,
    /// Laporan Markdown (komentar PR, email).
    pub report_md: String,
    /// Atestasi `ducad.verify-attestation/1` bila layanan punya kunci.
    pub attestation: Option<Value>,
    /// Run bulan ini termasuk yang ini.
    pub runs_used: u64,
    pub runs_limit: u64,
    pub tier: String,
}

struct Upload {
    name: String,
    bytes: Vec<u8>,
}

struct Request {
    part: Upload,
    spec: Vec<u8>,
    baseline: Option<Upload>,
}

/// Folder kerja yang dihapus apa pun hasilnya (termasuk saat handler
/// dibatalkan karena klien memutus koneksi).
struct WorkDir(PathBuf);

impl Drop for WorkDir {
    fn drop(&mut self) {
        if let Err(e) = std::fs::remove_dir_all(&self.0)
            && e.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!("folder verify {} gagal dihapus: {e}", self.0.display());
        }
    }
}

fn bad(msg: &str) -> AppError {
    AppError::BadRequest(msg.to_string())
}

fn mb(bytes: u64) -> u64 {
    bytes / crate::tier::MIB
}

async fn read_request(app: &AppState, mut multipart: Multipart) -> Result<Request> {
    let max_file = app.config.verify.max_file_bytes;
    let too_large = || {
        AppError::PayloadTooLarge(format!(
            "Berkas terlalu besar (maksimal {} MB)",
            mb(max_file)
        ))
    };
    let mut part = None;
    let mut spec = None;
    let mut baseline = None;
    while let Some(field) = multipart
        .next_field()
        .await
        .map_err(|_| bad("Body multipart tidak valid"))?
    {
        let field_name = field.name().unwrap_or("").to_string();
        let file_name = field.file_name().map(str::to_string);
        let bytes = field
            .bytes()
            .await
            .map_err(|_| bad("Body multipart tidak valid"))?
            .to_vec();
        match field_name.as_str() {
            "part" | "baseline" => {
                if bytes.is_empty() {
                    return Err(bad("Berkas part kosong"));
                }
                if bytes.len() as u64 > max_file {
                    return Err(too_large());
                }
                let name = sanitize_part_name(file_name.as_deref().unwrap_or("")).map_err(bad)?;
                let upload = Some(Upload { name, bytes });
                if field_name == "part" {
                    part = upload;
                } else {
                    baseline = upload;
                }
            }
            "spec" => {
                if bytes.len() > MAX_SPEC_BYTES {
                    return Err(bad("Spec terlalu besar (maksimal 1 MB)"));
                }
                spec = Some(bytes);
            }
            _ => return Err(bad("Field multipart tidak dikenal (part, spec, baseline)")),
        }
    }
    Ok(Request {
        part: part.ok_or_else(|| bad("Field `part` wajib diisi"))?,
        spec: spec.ok_or_else(|| bad("Field `spec` wajib diisi"))?,
        baseline,
    })
}

/// Catat run sebagai `running` di dalam transaksi yang mengunci baris
/// pengguna, sehingga permintaan paralel tidak bisa sama-sama lolos kuota.
/// Mengembalikan (id run, tier, run terpakai termasuk yang ini, batas).
async fn reserve_run(
    app: &AppState,
    user_id: &str,
    part: &Upload,
) -> Result<(String, Tier, u64, u64)> {
    let mut tx = app.db.begin().await?;
    let tier: Option<(String,)> =
        sqlx::query_as("SELECT license_tier FROM users WHERE id = ? FOR UPDATE")
            .bind(user_id)
            .fetch_optional(&mut *tx)
            .await?;
    let tier = Tier::from_db(
        &tier
            .ok_or_else(|| AppError::NotFound("Akun tidak ditemukan".to_string()))?
            .0,
    );
    let limit = app.config.verify.runs_for(tier);
    let (used,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM verify_runs
         WHERE user_id = ? AND created_at >= DATE_FORMAT(CURRENT_TIMESTAMP, '%Y-%m-01')",
    )
    .bind(user_id)
    .fetch_one(&mut *tx)
    .await?;
    let used = u64::try_from(used).unwrap_or(0);
    if used >= limit {
        return Err(AppError::QuotaExceeded(format!(
            "Kuota verifikasi akun {tier} bulan ini habis ({limit} run)"
        )));
    }
    let id = uuid::Uuid::new_v4().to_string();
    sqlx::query(
        "INSERT INTO verify_runs (id, user_id, part_name, part_sha256, verdict)
         VALUES (?, ?, ?, ?, 'running')",
    )
    .bind(&id)
    .bind(user_id)
    .bind(&part.name)
    .bind(sha256_hex(&part.bytes))
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok((id, tier, used + 1, limit))
}

async fn finish_run(app: &AppState, id: &str, verdict: &str, started: Instant) {
    let ms = i64::try_from(started.elapsed().as_millis()).unwrap_or(i64::MAX);
    if let Err(e) = sqlx::query("UPDATE verify_runs SET verdict = ?, duration_ms = ? WHERE id = ?")
        .bind(verdict)
        .bind(ms)
        .bind(id)
        .execute(&app.db)
        .await
    {
        tracing::error!("verify_runs {id} gagal diperbarui: {e}");
    }
}

/// Run yang gagal karena kesalahan permintaan (spec salah) atau layanan
/// (sibuk, galat internal) tidak dihitung ke kuota.
async fn forget_run(app: &AppState, id: &str) {
    if let Err(e) = sqlx::query("DELETE FROM verify_runs WHERE id = ?")
        .bind(id)
        .execute(&app.db)
        .await
    {
        tracing::error!("verify_runs {id} gagal dihapus: {e}");
    }
}

async fn write(path: &Path, bytes: &[u8]) -> Result<()> {
    tokio::fs::write(path, bytes)
        .await
        .map_err(|e| AppError::Internal(anyhow::anyhow!("gagal menulis {}: {e}", path.display())))
}

/// Jalankan CLI dan kembalikan (laporan, markdown, atestasi).
async fn run_cli(
    cfg: &crate::verify::VerifyConfig,
    req: &Request,
) -> Result<(Value, String, Option<Value>)> {
    let dir = WorkDir(std::env::temp_dir().join(format!("ducad-verify-{}", uuid::Uuid::new_v4())));
    let input = dir.0.join("in");
    let base_dir = dir.0.join("base");
    let out = dir.0.join("out");
    for d in [&input, &base_dir, &out] {
        tokio::fs::create_dir_all(d)
            .await
            .map_err(|e| AppError::Internal(anyhow::anyhow!("folder verify: {e}")))?;
    }
    let part_path = input.join(&req.part.name);
    let spec_path = input.join("spec.verify.json");
    write(&part_path, &req.part.bytes).await?;
    write(&spec_path, &req.spec).await?;

    let mut cmd = tokio::process::Command::new(&cfg.cli_path);
    cmd.arg("verify")
        .arg(&part_path)
        .arg("--spec")
        .arg(&spec_path)
        .arg("--out")
        .arg(&out)
        .arg("--timeout")
        .arg(cfg.timeout_secs.to_string());
    if let Some(b) = &req.baseline {
        let p = base_dir.join(&b.name);
        write(&p, &b.bytes).await?;
        cmd.arg("--baseline").arg(p);
    }
    if let Some(key) = &cfg.sign_key_path {
        cmd.arg("--sign").arg(key);
    }
    // Environment kosong: proses yang mengurai berkas tak tepercaya tidak
    // boleh melihat DATABASE_URL, JWT_SECRET, atau kunci provider.
    cmd.env_clear()
        .env("PATH", "/usr/local/bin:/usr/bin:/bin")
        .env("HOME", &dir.0)
        .env("DUCAD_LANG", "en")
        .current_dir(&dir.0)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let child = cmd
        .spawn()
        .map_err(|e| AppError::Internal(anyhow::anyhow!("ducad-cli tidak bisa dijalankan: {e}")))?;
    let limit = Duration::from_secs(cfg.timeout_secs).saturating_add(KILL_GRACE);
    let output = match tokio::time::timeout(limit, child.wait_with_output()).await {
        Ok(Ok(o)) => o,
        Ok(Err(e)) => return Err(AppError::Internal(anyhow::anyhow!("ducad-cli: {e}"))),
        // `kill_on_drop` membunuh proses saat future di-drop di sini.
        Err(_) => return Err(timeout_error(cfg.timeout_secs)),
    };

    let report_path = out.join("verify-report.json");
    match tokio::fs::read(&report_path).await {
        Ok(bytes) => {
            let report: Value = serde_json::from_slice(&bytes).map_err(|e| {
                AppError::Internal(anyhow::anyhow!("verify-report.json rusak: {e}"))
            })?;
            let md = tokio::fs::read_to_string(out.join("verify-report.md"))
                .await
                .unwrap_or_default();
            let attestation = match tokio::fs::read(out.join("verify-report.json.sig")).await {
                Ok(b) => serde_json::from_slice(&b).ok(),
                Err(_) => None,
            };
            Ok((report, md, attestation))
        }
        Err(_) => {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let work = format!("{}/", dir.0.display());
            match classify_exit(output.status.code()) {
                CliFailure::Usage => Err(AppError::BadRequest(scrub_stderr(&stderr, &work))),
                CliFailure::Timeout => Err(timeout_error(cfg.timeout_secs)),
                CliFailure::Internal => Err(AppError::Internal(anyhow::anyhow!(
                    "ducad-cli keluar {:?} tanpa laporan: {}",
                    output.status.code(),
                    scrub_stderr(&stderr, &work)
                ))),
            }
        }
    }
}

fn timeout_error(secs: u64) -> AppError {
    AppError::VerifyTimeout(format!(
        "Verifikasi melewati batas waktu {secs} detik; part terlalu besar atau rumit untuk layanan ini"
    ))
}

/// `POST /api/v1/verify`
pub async fn verify(
    claims: JwtClaims,
    State(app): State<AppState>,
    multipart: std::result::Result<Multipart, MultipartRejection>,
) -> Result<Json<ApiResponse<VerifyResponse>>> {
    if !app.verify_ready {
        return Err(AppError::Unavailable(
            "Layanan verifikasi belum dikonfigurasi di server ini".to_string(),
        ));
    }
    let multipart = multipart.map_err(|_| bad("Permintaan harus multipart/form-data"))?;
    let req = read_request(&app, multipart).await?;

    let (run_id, tier, runs_used, runs_limit) = reserve_run(&app, &claims.sub, &req.part).await?;
    let started = Instant::now();

    let permit = match tokio::time::timeout(
        SLOT_WAIT,
        std::sync::Arc::clone(&app.verify_slots).acquire_owned(),
    )
    .await
    {
        Ok(Ok(p)) => p,
        _ => {
            forget_run(&app, &run_id).await;
            return Err(AppError::Busy(
                "Layanan verifikasi sedang penuh; coba lagi sebentar lagi".to_string(),
            ));
        }
    };
    let result = run_cli(&app.config.verify, &req).await;
    drop(permit);

    match result {
        Ok((report, report_md, attestation)) => {
            let verdict = report["verdict"].as_str().unwrap_or("error").to_string();
            finish_run(&app, &run_id, &verdict, started).await;
            Ok(Json(ApiResponse::ok(VerifyResponse {
                verdict,
                report,
                report_md,
                attestation,
                runs_used,
                runs_limit,
                tier: tier.as_str().to_string(),
            })))
        }
        Err(e @ AppError::VerifyTimeout(_)) => {
            finish_run(&app, &run_id, "timeout", started).await;
            Err(e)
        }
        Err(e) => {
            forget_run(&app, &run_id).await;
            Err(e)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verify::VerifyConfig;

    /// Jalur proses sungguhan: butuh binari `ducad-cli` di
    /// `DUCAD_CLI_FOR_TESTS` dan folder fixture STEP di
    /// `DUCAD_VERIFY_FIXTURES` (`ducad-editor/crates/ducad-cli/tests/verify-corpus/fixtures`).
    /// Tanpa keduanya tes dilewati (CI server tidak membangun editor).
    fn env() -> Option<(VerifyConfig, PathBuf)> {
        let cli = std::env::var("DUCAD_CLI_FOR_TESTS").ok()?;
        let fix = PathBuf::from(std::env::var("DUCAD_VERIFY_FIXTURES").ok()?);
        Some((
            VerifyConfig {
                cli_path: cli,
                timeout_secs: 60,
                ..VerifyConfig::default()
            },
            fix,
        ))
    }

    fn upload(fix: &Path, file: &str, name: &str) -> Upload {
        Upload {
            name: name.to_string(),
            bytes: std::fs::read(fix.join(file)).unwrap(),
        }
    }

    #[tokio::test]
    async fn cli_sungguhan_lulus_gagal_dan_spec_salah() {
        let Some((cfg, fix)) = env() else {
            eprintln!("dilewati: DUCAD_CLI_FOR_TESTS/DUCAD_VERIFY_FIXTURES tidak diset");
            return;
        };
        let spec = std::fs::read(fix.join("plate-1.verify.json")).unwrap();

        let ok = Request {
            part: upload(&fix, "plate-1-ok.step", "plate.step"),
            spec: spec.clone(),
            baseline: None,
        };
        let (report, md, att) = run_cli(&cfg, &ok).await.unwrap();
        assert_eq!(report["verdict"], "pass");
        assert_eq!(report["inputs"][0]["file"], "plate.step");
        assert!(md.contains("DuCAD Verify: PASS"));
        assert!(att.is_none());

        let bad = Request {
            part: upload(&fix, "plate-1-drop_hole.step", "plate.step"),
            spec: spec.clone(),
            baseline: Some(upload(&fix, "plate-1-ok.step", "plate-rev-a.step")),
        };
        let (report, _, _) = run_cli(&cfg, &bad).await.unwrap();
        assert_eq!(report["verdict"], "fail");
        assert_eq!(report["inputs"][2]["role"], "baseline");

        let broken = Request {
            part: Upload {
                name: "broken.step".into(),
                bytes: b"ISO-10303-21;\nEND-ISO-10303-21;\n".to_vec(),
            },
            spec: spec.clone(),
            baseline: None,
        };
        let (report, _, _) = run_cli(&cfg, &broken).await.unwrap();
        assert_eq!(report["verdict"], "error");

        let usage = Request {
            part: upload(&fix, "plate-1-ok.step", "plate.step"),
            spec: br#"{"schema":"ducad.verify/1","units":"in"}"#.to_vec(),
            baseline: None,
        };
        match run_cli(&cfg, &usage).await {
            Err(AppError::BadRequest(m)) => {
                assert!(!m.contains("ducad-verify-"), "path server bocor: {m}");
                assert!(!m.is_empty());
            }
            other => panic!("harus BadRequest, dapat {:?}", other.map(|r| r.0)),
        }
    }

    #[tokio::test]
    async fn binari_hilang_adalah_galat_internal() {
        let cfg = VerifyConfig {
            cli_path: "/nonexistent/ducad-cli".into(),
            ..VerifyConfig::default()
        };
        let req = Request {
            part: Upload {
                name: "a.step".into(),
                bytes: b"x".to_vec(),
            },
            spec: b"{}".to_vec(),
            baseline: None,
        };
        assert!(matches!(
            run_cli(&cfg, &req).await,
            Err(AppError::Internal(_))
        ));
    }
}
