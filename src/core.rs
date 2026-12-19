use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs::{self, File};
use std::io::{BufReader, Read};
use std::path::Path;

use fastcdc::v2020::{
    FastCDC, StreamCDC, AVERAGE_MAX, AVERAGE_MIN, MAXIMUM_MAX, MAXIMUM_MIN, MINIMUM_MAX,
    MINIMUM_MIN,
};

pub const DEFAULT_MIN_SIZE: usize = 16_384;
pub const DEFAULT_AVG_SIZE: usize = 65_536;
pub const DEFAULT_MAX_SIZE: usize = 262_144;
pub const DEFAULT_MAX_FILE_BYTES: u64 = 256 * 1024 * 1024;
pub const FIXED_MIN_SIZE: usize = 64;
pub const FIXED_MAX_SIZE: usize = 67_108_864;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditError {
    InvalidParams(String),
    NotFound(String),
    FileTooLarge(String),
    Io(String),
}

impl fmt::Display for AuditError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AuditError::InvalidParams(msg)
            | AuditError::NotFound(msg)
            | AuditError::FileTooLarge(msg)
            | AuditError::Io(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for AuditError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChunkInfo {
    pub offset: u64,
    pub length: usize,
    pub hash: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct CompareModeStats {
    pub old_bytes: u64,
    pub new_bytes: u64,
    pub old_chunks: usize,
    pub new_chunks: usize,
    pub unique_bytes_union: u64,
    pub shared_bytes: u64,
    pub delta_bytes: u64,
    pub dedup_ratio: f64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct CompareReport {
    pub fixed_chunk_size: usize,
    pub min_size: usize,
    pub avg_size: usize,
    pub max_size: usize,
    pub fixed: CompareModeStats,
    pub fastcdc: CompareModeStats,
    pub delta_reduction_bytes: i64,
    pub delta_reduction_ratio: f64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileAuditMeta {
    pub path: String,
    pub size_bytes: u64,
    pub fixed_chunks: usize,
    pub fastcdc_chunks: usize,
}

#[derive(Debug, Clone, PartialEq)]
pub struct AuditModeSummary {
    pub unique_bytes: u64,
    pub duplicate_bytes: u64,
    pub dedup_ratio: f64,
    pub unique_chunks: usize,
    pub shared_chunks: usize,
}

#[derive(Debug, Clone, PartialEq)]
pub struct AuditReport {
    pub file_count: usize,
    pub total_bytes: u64,
    pub fixed_chunk_size: usize,
    pub min_size: usize,
    pub avg_size: usize,
    pub max_size: usize,
    pub per_file: Vec<FileAuditMeta>,
    pub fixed: AuditModeSummary,
    pub fastcdc: AuditModeSummary,
    pub cdc_extra_savings_bytes: i64,
}

pub fn validate_fastcdc_params(
    min_size: usize,
    avg_size: usize,
    max_size: usize,
) -> Result<(), AuditError> {
    if !(MINIMUM_MIN..=MINIMUM_MAX).contains(&min_size) {
        return Err(AuditError::InvalidParams(format!(
            "min_size must be in [{MINIMUM_MIN}, {MINIMUM_MAX}], got {min_size}"
        )));
    }
    if !(AVERAGE_MIN..=AVERAGE_MAX).contains(&avg_size) {
        return Err(AuditError::InvalidParams(format!(
            "avg_size must be in [{AVERAGE_MIN}, {AVERAGE_MAX}], got {avg_size}"
        )));
    }
    if !(MAXIMUM_MIN..=MAXIMUM_MAX).contains(&max_size) {
        return Err(AuditError::InvalidParams(format!(
            "max_size must be in [{MAXIMUM_MIN}, {MAXIMUM_MAX}], got {max_size}"
        )));
    }
    if !min_size.is_multiple_of(2) || !avg_size.is_multiple_of(2) || !max_size.is_multiple_of(2) {
        return Err(AuditError::InvalidParams(
            "min_size, avg_size, and max_size must all be even integers for FastCDC v2020"
                .to_string(),
        ));
    }
    if min_size > avg_size {
        return Err(AuditError::InvalidParams(format!(
            "min_size ({min_size}) must be <= avg_size ({avg_size})"
        )));
    }
    if avg_size > max_size {
        return Err(AuditError::InvalidParams(format!(
            "avg_size ({avg_size}) must be <= max_size ({max_size})"
        )));
    }
    Ok(())
}

pub fn validate_fixed_chunk_size(chunk_size: usize) -> Result<(), AuditError> {
    if !(FIXED_MIN_SIZE..=FIXED_MAX_SIZE).contains(&chunk_size) {
        return Err(AuditError::InvalidParams(format!(
            "chunk_size must be in [{FIXED_MIN_SIZE}, {FIXED_MAX_SIZE}], got {chunk_size}"
        )));
    }
    Ok(())
}

fn open_validated_regular_file(path: &str, max_file_bytes: u64) -> Result<(File, u64), AuditError> {
    let meta = fs::symlink_metadata(path).map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            AuditError::NotFound(format!("file not found: {path}"))
        } else {
            AuditError::Io(format!("cannot stat '{path}': {err}"))
        }
    })?;
    let file_type = meta.file_type();
    if file_type.is_symlink() {
        return Err(AuditError::InvalidParams(format!(
            "refusing to open symlink: {path}"
        )));
    }
    if !file_type.is_file() {
        return Err(AuditError::InvalidParams(format!(
            "path is not a regular file: {path}"
        )));
    }
    let size = meta.len();
    if size > max_file_bytes {
        return Err(AuditError::FileTooLarge(format!(
            "file '{path}' size ({size} bytes) exceeds limit ({max_file_bytes} bytes)"
        )));
    }
    let file = File::open(Path::new(path)).map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            AuditError::NotFound(format!("file not found: {path}"))
        } else {
            AuditError::Io(format!("cannot open '{path}': {err}"))
        }
    })?;
    Ok((file, size))
}

pub fn chunk_bytes(
    data: &[u8],
    min_size: usize,
    avg_size: usize,
    max_size: usize,
) -> Result<Vec<ChunkInfo>, AuditError> {
    validate_fastcdc_params(min_size, avg_size, max_size)?;
    if data.is_empty() {
        return Ok(Vec::new());
    }
    let chunker = FastCDC::new(data, min_size, avg_size, max_size);
    let mut out = Vec::new();
    for chunk in chunker {
        let end = chunk.offset + chunk.length;
        let hash = blake3::hash(&data[chunk.offset..end]).to_hex().to_string();
        out.push(ChunkInfo {
            offset: chunk.offset as u64,
            length: chunk.length,
            hash,
        });
    }
    Ok(out)
}

pub fn chunk_file(
    path: &str,
    min_size: usize,
    avg_size: usize,
    max_size: usize,
    max_file_bytes: u64,
) -> Result<Vec<ChunkInfo>, AuditError> {
    validate_fastcdc_params(min_size, avg_size, max_size)?;
    let (file, size) = open_validated_regular_file(path, max_file_bytes)?;
    if size == 0 {
        return Ok(Vec::new());
    }
    let reader = BufReader::new(file);
    let chunker = StreamCDC::new(reader, min_size, avg_size, max_size);
    let mut out = Vec::new();
    let mut total_read: u64 = 0;
    for item in chunker {
        let chunk = item.map_err(|err| AuditError::Io(format!("error reading '{path}': {err}")))?;
        total_read = total_read.saturating_add(chunk.length as u64);
        if total_read > max_file_bytes {
            return Err(AuditError::FileTooLarge(format!(
                "file '{path}' grew beyond limit ({max_file_bytes} bytes) while reading"
            )));
        }
        let hash = blake3::hash(&chunk.data).to_hex().to_string();
        out.push(ChunkInfo {
            offset: chunk.offset,
            length: chunk.length,
            hash,
        });
    }
    Ok(out)
}

pub fn fixed_chunk_bytes(data: &[u8], chunk_size: usize) -> Result<Vec<ChunkInfo>, AuditError> {
    validate_fixed_chunk_size(chunk_size)?;
    if data.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::with_capacity(data.len().div_ceil(chunk_size));
    let mut offset: u64 = 0;
    for slice in data.chunks(chunk_size) {
        let hash = blake3::hash(slice).to_hex().to_string();
        out.push(ChunkInfo {
            offset,
            length: slice.len(),
            hash,
        });
        offset += slice.len() as u64;
    }
    Ok(out)
}

fn digest_bytes(data: &[u8]) -> [u8; 32] {
    *blake3::hash(data).as_bytes()
}

fn compute_compare_stats(
    old_chunks: Vec<([u8; 32], usize)>,
    new_chunks: Vec<([u8; 32], usize)>,
    old_bytes: u64,
    new_bytes: u64,
) -> CompareModeStats {
    let old_count = old_chunks.len();
    let new_count = new_chunks.len();
    let mut old_set: HashSet<[u8; 32]> = HashSet::with_capacity(old_count);
    let mut union_map: HashMap<[u8; 32], usize> = HashMap::with_capacity(old_count + new_count);

    for (hash, len) in old_chunks {
        old_set.insert(hash);
        union_map.entry(hash).or_insert(len);
    }

    let mut shared_bytes: u64 = 0;
    let mut delta_bytes: u64 = 0;
    for (hash, len) in new_chunks {
        union_map.entry(hash).or_insert(len);
        if old_set.contains(&hash) {
            shared_bytes += len as u64;
        } else {
            delta_bytes += len as u64;
        }
    }

    let unique_bytes_union: u64 = union_map.values().map(|&len| len as u64).sum();
    let dedup_ratio = if new_bytes == 0 {
        0.0
    } else {
        shared_bytes as f64 / new_bytes as f64
    };

    CompareModeStats {
        old_bytes,
        new_bytes,
        old_chunks: old_count,
        new_chunks: new_count,
        unique_bytes_union,
        shared_bytes,
        delta_bytes,
        dedup_ratio,
    }
}

pub fn compare_dedup(
    old_data: &[u8],
    new_data: &[u8],
    min_size: usize,
    avg_size: usize,
    max_size: usize,
) -> Result<CompareReport, AuditError> {
    validate_fastcdc_params(min_size, avg_size, max_size)?;
    validate_fixed_chunk_size(avg_size)?;

    let old_fixed = old_data
        .chunks(avg_size)
        .map(|s| (digest_bytes(s), s.len()))
        .collect::<Vec<_>>();
    let new_fixed = new_data
        .chunks(avg_size)
        .map(|s| (digest_bytes(s), s.len()))
        .collect::<Vec<_>>();
    let fixed = compute_compare_stats(
        old_fixed,
        new_fixed,
        old_data.len() as u64,
        new_data.len() as u64,
    );

    let old_cdc = if old_data.is_empty() {
        Vec::new()
    } else {
        FastCDC::new(old_data, min_size, avg_size, max_size)
            .map(|c| {
                (
                    digest_bytes(&old_data[c.offset..c.offset + c.length]),
                    c.length,
                )
            })
            .collect::<Vec<_>>()
    };
    let new_cdc = if new_data.is_empty() {
        Vec::new()
    } else {
        FastCDC::new(new_data, min_size, avg_size, max_size)
            .map(|c| {
                (
                    digest_bytes(&new_data[c.offset..c.offset + c.length]),
                    c.length,
                )
            })
            .collect::<Vec<_>>()
    };
    let fastcdc = compute_compare_stats(
        old_cdc,
        new_cdc,
        old_data.len() as u64,
        new_data.len() as u64,
    );

    let delta_reduction_bytes = fixed.delta_bytes as i64 - fastcdc.delta_bytes as i64;
    let delta_reduction_ratio = if fixed.delta_bytes == 0 {
        0.0
    } else {
        delta_reduction_bytes as f64 / fixed.delta_bytes as f64
    };

    Ok(CompareReport {
        fixed_chunk_size: avg_size,
        min_size,
        avg_size,
        max_size,
        fixed,
        fastcdc,
        delta_reduction_bytes,
        delta_reduction_ratio,
    })
}

struct RunningAudit {
    seen: HashSet<[u8; 32]>,
    unique_bytes: u64,
    duplicate_bytes: u64,
    unique_chunks: usize,
    shared_chunks: usize,
}

impl RunningAudit {
    fn new() -> Self {
        Self {
            seen: HashSet::new(),
            unique_bytes: 0,
            duplicate_bytes: 0,
            unique_chunks: 0,
            shared_chunks: 0,
        }
    }

    fn record(&mut self, digest: [u8; 32], length: usize) {
        if self.seen.insert(digest) {
            self.unique_chunks += 1;
            self.unique_bytes += length as u64;
        } else {
            self.shared_chunks += 1;
            self.duplicate_bytes += length as u64;
        }
    }

    fn finish(self, total_bytes: u64) -> AuditModeSummary {
        let dedup_ratio = if total_bytes == 0 {
            0.0
        } else {
            self.duplicate_bytes as f64 / total_bytes as f64
        };
        AuditModeSummary {
            unique_bytes: self.unique_bytes,
            duplicate_bytes: self.duplicate_bytes,
            dedup_ratio,
            unique_chunks: self.unique_chunks,
            shared_chunks: self.shared_chunks,
        }
    }
}

fn stream_fixed_chunks(
    file: File,
    path: &str,
    chunk_size: usize,
    max_file_bytes: u64,
    audit: &mut RunningAudit,
) -> Result<(usize, u64), AuditError> {
    let mut reader = BufReader::new(file);
    let mut buf = vec![0u8; chunk_size];
    let mut count = 0usize;
    let mut total = 0u64;
    loop {
        let mut filled = 0usize;
        while filled < chunk_size {
            let n = reader
                .read(&mut buf[filled..])
                .map_err(|err| AuditError::Io(format!("error reading '{path}': {err}")))?;
            if n == 0 {
                break;
            }
            filled += n;
        }
        if filled == 0 {
            break;
        }
        total = total.saturating_add(filled as u64);
        if total > max_file_bytes {
            return Err(AuditError::FileTooLarge(format!(
                "file '{path}' grew beyond limit ({max_file_bytes} bytes) while reading"
            )));
        }
        audit.record(digest_bytes(&buf[..filled]), filled);
        count += 1;
        if filled < chunk_size {
            break;
        }
    }
    Ok((count, total))
}

pub fn audit_files(
    paths: &[String],
    min_size: usize,
    avg_size: usize,
    max_size: usize,
    max_file_bytes: u64,
) -> Result<AuditReport, AuditError> {
    validate_fastcdc_params(min_size, avg_size, max_size)?;
    validate_fixed_chunk_size(avg_size)?;

    let mut fixed_audit = RunningAudit::new();
    let mut cdc_audit = RunningAudit::new();
    let mut per_file = Vec::with_capacity(paths.len());
    let mut total_bytes: u64 = 0;

    for path in paths {
        let (file_fixed, size) = open_validated_regular_file(path, max_file_bytes)?;
        let (fixed_chunks, fixed_read) =
            stream_fixed_chunks(file_fixed, path, avg_size, max_file_bytes, &mut fixed_audit)?;

        let (file_cdc, _) = open_validated_regular_file(path, max_file_bytes)?;
        let mut cdc_chunks = 0usize;
        let mut cdc_read: u64 = 0;
        if size > 0 {
            let reader = BufReader::new(file_cdc);
            let chunker = StreamCDC::new(reader, min_size, avg_size, max_size);
            for item in chunker {
                let chunk =
                    item.map_err(|err| AuditError::Io(format!("error reading '{path}': {err}")))?;
                cdc_read = cdc_read.saturating_add(chunk.length as u64);
                if cdc_read > max_file_bytes {
                    return Err(AuditError::FileTooLarge(format!(
                        "file '{path}' grew beyond limit ({max_file_bytes} bytes) while reading"
                    )));
                }
                cdc_audit.record(digest_bytes(&chunk.data), chunk.length);
                cdc_chunks += 1;
            }
        }

        if fixed_read != cdc_read {
            return Err(AuditError::Io(format!(
                "file '{path}' changed size during audit ({fixed_read} vs {cdc_read} bytes)"
            )));
        }

        total_bytes = total_bytes.saturating_add(fixed_read);
        per_file.push(FileAuditMeta {
            path: path.clone(),
            size_bytes: fixed_read,
            fixed_chunks,
            fastcdc_chunks: cdc_chunks,
        });
    }

    let fixed = fixed_audit.finish(total_bytes);
    let fastcdc = cdc_audit.finish(total_bytes);
    let cdc_extra_savings_bytes = fastcdc.duplicate_bytes as i64 - fixed.duplicate_bytes as i64;

    Ok(AuditReport {
        file_count: per_file.len(),
        total_bytes,
        fixed_chunk_size: avg_size,
        min_size,
        avg_size,
        max_size,
        per_file,
        fixed,
        fastcdc,
        cdc_extra_savings_bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn seeded_bytes(len: usize, seed: u64) -> Vec<u8> {
        let mut state = seed;
        let mut out = Vec::with_capacity(len);
        for _ in 0..len {
            // SplitMix64 PRNG for deterministic pseudo-random test blobs
            state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^= z >> 31;
            out.push((z & 0xFF) as u8);
        }
        out
    }

    fn temp_test_dir(tag: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock after epoch")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "pyo3_xet_cdc_audit_test_{tag}_{}_{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create temp test dir");
        dir
    }

    #[test]
    fn empty_input_returns_empty_and_zero_stats() {
        assert!(chunk_bytes(&[], 4096, 16384, 65536).unwrap().is_empty());
        assert!(fixed_chunk_bytes(&[], 16384).unwrap().is_empty());
        let report = compare_dedup(&[], &[], 4096, 16384, 65536).unwrap();
        assert_eq!(report.fixed.old_bytes, 0);
        assert_eq!(report.fixed.new_bytes, 0);
        assert_eq!(report.fixed.dedup_ratio, 0.0);
        assert_eq!(report.fastcdc.shared_bytes, 0);
        assert_eq!(report.fastcdc.delta_bytes, 0);
        assert_eq!(report.delta_reduction_bytes, 0);
        assert_eq!(report.delta_reduction_ratio, 0.0);
    }

    #[test]
    fn chunk_continuity_and_determinism() {
        let data = seeded_bytes(512 * 1024 + 13, 42);
        let c1 = chunk_bytes(&data, 4096, 16384, 65536).unwrap();
        let c2 = chunk_bytes(&data, 4096, 16384, 65536).unwrap();
        assert_eq!(c1, c2);

        let mut cursor: u64 = 0;
        for chunk in &c1 {
            assert_eq!(chunk.offset, cursor);
            assert!(chunk.length > 0);
            assert!(chunk.length <= 65536);
            assert_eq!(chunk.hash.len(), 64);
            cursor += chunk.length as u64;
        }
        assert_eq!(cursor, data.len() as u64);

        let fixed = fixed_chunk_bytes(&data, 16384).unwrap();
        let fixed_total: u64 = fixed.iter().map(|c| c.length as u64).sum();
        assert_eq!(fixed_total, data.len() as u64);
        assert_eq!(fixed.len(), data.len().div_ceil(16384));
    }

    #[test]
    fn byte_shift_favors_fastcdc_over_fixed() {
        let old = seeded_bytes(1024 * 1024, 20261219);
        let prefix = seeded_bytes(137, 999);
        let mut shifted = Vec::with_capacity(old.len() + prefix.len());
        shifted.extend_from_slice(&old[..17]);
        shifted.extend_from_slice(&prefix);
        shifted.extend_from_slice(&old[17..]);

        let report = compare_dedup(&old, &shifted, 4096, 16384, 65536).unwrap();
        assert_eq!(
            report.fixed.shared_bytes + report.fixed.delta_bytes,
            shifted.len() as u64
        );
        assert_eq!(
            report.fastcdc.shared_bytes + report.fastcdc.delta_bytes,
            shifted.len() as u64
        );
        assert!(
            report.fastcdc.dedup_ratio > 0.85,
            "expected fastcdc dedup > 0.85, got {}",
            report.fastcdc.dedup_ratio
        );
        assert!(
            report.fastcdc.dedup_ratio > report.fixed.dedup_ratio + 0.50,
            "expected fastcdc ({}) to beat fixed ({}) by > 0.50",
            report.fastcdc.dedup_ratio,
            report.fixed.dedup_ratio
        );
        assert!(report.delta_reduction_bytes > 0);
    }

    #[test]
    fn validation_rejects_invalid_bounds_and_odd_sizes() {
        let data = [1u8; 256];
        assert!(chunk_bytes(&data, 32, 256, 1024).is_err());
        assert!(chunk_bytes(&data, 64, 128, 1024).is_err());
        assert!(chunk_bytes(&data, 64, 256, 512).is_err());
        assert!(chunk_bytes(&data, 1024, 512, 2048).is_err());
        assert!(chunk_bytes(&data, 256, 4096, 2048).is_err());
        assert!(chunk_bytes(&data, 65, 256, 1024).is_err());
        assert!(chunk_bytes(&data, 64, 256, MAXIMUM_MAX + 2).is_err());
        assert!(fixed_chunk_bytes(&data, 0).is_err());
        assert!(fixed_chunk_bytes(&data, 63).is_err());
        assert!(fixed_chunk_bytes(&data, FIXED_MAX_SIZE + 1).is_err());
    }

    #[test]
    fn chunk_file_and_audit_files_match_in_memory() {
        let dir = temp_test_dir("files");
        let p1 = dir.join("v1.bin");
        let p2 = dir.join("v2.bin");
        let old = seeded_bytes(256 * 1024, 7);
        let ins = seeded_bytes(137, 88);
        let mut new_data = Vec::with_capacity(old.len() + ins.len());
        new_data.extend_from_slice(&old[..17]);
        new_data.extend_from_slice(&ins);
        new_data.extend_from_slice(&old[17..]);
        fs::write(&p1, &old).unwrap();
        fs::write(&p2, &new_data).unwrap();

        let p1s = p1.to_string_lossy().to_string();
        let p2s = p2.to_string_lossy().to_string();

        let mem_chunks = chunk_bytes(&old, 4096, 16384, 65536).unwrap();
        let file_chunks = chunk_file(&p1s, 4096, 16384, 65536, DEFAULT_MAX_FILE_BYTES).unwrap();
        assert_eq!(mem_chunks, file_chunks);

        let audit = audit_files(&[p1s.clone(), p2s], 4096, 16384, 65536, DEFAULT_MAX_FILE_BYTES)
            .unwrap();
        assert_eq!(audit.file_count, 2);
        assert_eq!(audit.total_bytes, (old.len() + new_data.len()) as u64);
        assert_eq!(
            audit.fastcdc.unique_bytes + audit.fastcdc.duplicate_bytes,
            audit.total_bytes
        );
        assert!(audit.cdc_extra_savings_bytes > 0);

        // Missing file, directory, and oversized file errors
        let missing = dir.join("missing.bin").to_string_lossy().to_string();
        assert!(matches!(
            chunk_file(&missing, 4096, 16384, 65536, DEFAULT_MAX_FILE_BYTES),
            Err(AuditError::NotFound(_))
        ));
        assert!(matches!(
            chunk_file(
                &dir.to_string_lossy(),
                4096,
                16384,
                65536,
                DEFAULT_MAX_FILE_BYTES
            ),
            Err(AuditError::InvalidParams(_))
        ));
        assert!(matches!(
            chunk_file(&p1s, 4096, 16384, 65536, 1024),
            Err(AuditError::FileTooLarge(_))
        ));

        let _ = fs::remove_dir_all(&dir);
    }
}
