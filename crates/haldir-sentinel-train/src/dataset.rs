//! Compact zero-PII `.hds` (`HDS1`) binary dataset reader/writer and session-grouped splitter.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::Path;

use haldir_sentinel_proto::arch::{EVENT_FEATURES, SUMMARY_FEATURES, WINDOW_LEN};
use haldir_sentinel_proto::wire::SentinelClass;
use rand_chacha::ChaCha8Rng;
use rand_chacha::rand_core::{Rng, SeedableRng};

use crate::error::TrainError;

pub const HDS_MAGIC: [u8; 4] = *b"HDS1";
pub const HDS_VERSION: u16 = 1;
pub const HDS_HEADER_LEN: usize = 16;
pub const HDS_RECORD_LEN: usize =
    8 + 1 + 1 + (WINDOW_LEN * EVENT_FEATURES * 2) + (SUMMARY_FEATURES * 4);
const MAX_HDS_RECORDS: u64 = 10_000_000;

/// Single zero-PII sliding-window training/validation record.
#[derive(Debug, Clone)]
pub struct DatasetSample {
    pub session_group_hash: u64,
    pub label: SentinelClass,
    pub len: u8,
    pub events: [[i16; EVENT_FEATURES]; WINDOW_LEN],
    pub summary: [f32; SUMMARY_FEATURES],
}

/// Writes `samples` atomically to `path` in `HDS1` little-endian binary format.
pub fn write_hds(path: &Path, samples: &[DatasetSample]) -> Result<(), TrainError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("hds.tmp");
    {
        let file = File::create(&tmp)?;
        let mut writer = BufWriter::new(file);
        write_hds_writer(&mut writer, samples)?;
        writer.flush()?;
        writer.get_ref().sync_all()?;
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

/// Writes `samples` to any [`Write`] sink in `HDS1` binary format.
pub fn write_hds_writer<W: Write>(writer: &mut W, samples: &[DatasetSample]) -> Result<(), TrainError> {
    let mut header = [0u8; HDS_HEADER_LEN];
    header[0..4].copy_from_slice(&HDS_MAGIC);
    header[4..6].copy_from_slice(&HDS_VERSION.to_le_bytes());
    header[6..8].copy_from_slice(&0u16.to_le_bytes());
    header[8..16].copy_from_slice(&(samples.len() as u64).to_le_bytes());
    writer.write_all(&header)?;

    let mut rec = vec![0u8; HDS_RECORD_LEN];
    for s in samples {
        if s.len == 0 || usize::from(s.len) > WINDOW_LEN {
            return Err(TrainError::DatasetFormat(format!("invalid window len {}", s.len)));
        }
        rec[0..8].copy_from_slice(&s.session_group_hash.to_le_bytes());
        rec[8] = s.label.as_u8();
        rec[9] = s.len;
        let mut off = 10;
        for row in &s.events {
            for &val in row {
                rec[off..off + 2].copy_from_slice(&val.to_le_bytes());
                off += 2;
            }
        }
        for &val in &s.summary {
            if !val.is_finite() {
                return Err(TrainError::DatasetFormat("non-finite summary float".to_owned()));
            }
            rec[off..off + 4].copy_from_slice(&val.to_le_bytes());
            off += 4;
        }
        writer.write_all(&rec)?;
    }
    Ok(())
}

/// Reads and strictly validates all `HDS1` records from `path`.
pub fn read_hds(path: &Path) -> Result<Vec<DatasetSample>, TrainError> {
    let file = File::open(path)?;
    let file_len = file.metadata()?.len();
    let mut reader = BufReader::new(file);
    let mut header = [0u8; HDS_HEADER_LEN];
    reader.read_exact(&mut header)?;
    if header[0..4] != HDS_MAGIC {
        return Err(TrainError::DatasetFormat("bad magic (expected HDS1)".to_owned()));
    }
    let version = u16::from_le_bytes([header[4], header[5]]);
    let reserved = u16::from_le_bytes([header[6], header[7]]);
    if version != HDS_VERSION || reserved != 0 {
        return Err(TrainError::DatasetFormat(format!(
            "unsupported header version={version} reserved={reserved}"
        )));
    }
    let count = u64::from_le_bytes([
        header[8], header[9], header[10], header[11], header[12], header[13], header[14],
        header[15],
    ]);
    if count > MAX_HDS_RECORDS {
        return Err(TrainError::DatasetFormat(format!("record count {count} exceeds cap")));
    }
    let expected_len = (HDS_HEADER_LEN as u64)
        .checked_add(count.saturating_mul(HDS_RECORD_LEN as u64))
        .ok_or_else(|| TrainError::DatasetFormat("file length overflow".to_owned()))?;
    if file_len != expected_len {
        return Err(TrainError::DatasetFormat(format!(
            "length mismatch: expected {expected_len}, got {file_len}"
        )));
    }

    let mut samples = Vec::with_capacity(usize::try_from(count).unwrap_or(0));
    let mut rec = vec![0u8; HDS_RECORD_LEN];
    for idx in 0..count {
        reader.read_exact(&mut rec)?;
        let hash = u64::from_le_bytes([
            rec[0], rec[1], rec[2], rec[3], rec[4], rec[5], rec[6], rec[7],
        ]);
        let label = SentinelClass::from_u8(rec[8])
            .ok_or_else(|| TrainError::DatasetFormat(format!("invalid label {} at {idx}", rec[8])))?;
        let len = rec[9];
        if len == 0 || usize::from(len) > WINDOW_LEN {
            return Err(TrainError::DatasetFormat(format!("invalid window len {len} at {idx}")));
        }
        let mut events = [[0i16; EVENT_FEATURES]; WINDOW_LEN];
        let mut off = 10;
        for row in &mut events {
            for slot in row.iter_mut() {
                *slot = i16::from_le_bytes([rec[off], rec[off + 1]]);
                off += 2;
            }
        }
        let mut summary = [0.0f32; SUMMARY_FEATURES];
        for slot in &mut summary {
            let val = f32::from_le_bytes([rec[off], rec[off + 1], rec[off + 2], rec[off + 3]]);
            if !val.is_finite() {
                return Err(TrainError::DatasetFormat(format!("non-finite summary float at {idx}")));
            }
            *slot = val;
            off += 4;
        }
        samples.push(DatasetSample {
            session_group_hash: hash,
            label,
            len,
            events,
            summary,
        });
    }
    Ok(samples)
}

fn shuffle_u64(slice: &mut [u64], rng: &mut ChaCha8Rng) {
    if slice.len() < 2 {
        return;
    }
    for i in (1..slice.len()).rev() {
        let j = (rng.next_u64() as usize) % (i + 1);
        slice.swap(i, j);
    }
}

/// Splits `samples` into `(train, val)` grouped strictly by `session_group_hash`
/// (stratified by majority class per session group) so train and val share ZERO sessions.
pub fn split_grouped(
    samples: &[DatasetSample],
    val_fraction: f32,
    seed: u64,
) -> (Vec<DatasetSample>, Vec<DatasetSample>) {
    let frac = if val_fraction.is_finite() {
        val_fraction.clamp(0.0, 0.5)
    } else {
        0.2
    };
    let mut groups: BTreeMap<u64, Vec<usize>> = BTreeMap::new();
    for (idx, s) in samples.iter().enumerate() {
        groups.entry(s.session_group_hash).or_default().push(idx);
    }

    let mut by_class: [Vec<u64>; 4] = [Vec::new(), Vec::new(), Vec::new(), Vec::new()];
    for (&gid, idxs) in &groups {
        let mut counts = [0usize; 4];
        for &i in idxs {
            counts[usize::from(samples[i].label.as_u8())] += 1;
        }
        let maj = counts
            .iter()
            .enumerate()
            .skip(1)
            .fold((0usize, counts[0]), |best, (c, &n)| if n > best.1 { (c, n) } else { best })
            .0;
        by_class[maj].push(gid);
    }

    let mut rng = ChaCha8Rng::seed_from_u64(seed);
    let mut val_groups = std::collections::BTreeSet::new();
    for class_groups in &mut by_class {
        shuffle_u64(class_groups, &mut rng);
        if class_groups.len() < 2 || frac <= 0.0 {
            continue;
        }
        let want = ((class_groups.len() as f32) * frac).round() as usize;
        let n_val = want.clamp(1, class_groups.len() - 1);
        for &gid in &class_groups[..n_val] {
            val_groups.insert(gid);
        }
    }

    let mut train = Vec::new();
    let mut val = Vec::new();
    for s in samples {
        if val_groups.contains(&s.session_group_hash) {
            val.push(s.clone());
        } else {
            train.push(s.clone());
        }
    }
    (train, val)
}
