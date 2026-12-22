//! Contamination-robust PU / trimmed loss weighting for benign training windows.

use haldir_sentinel_proto::wire::SentinelClass;

use crate::dataset::DatasetSample;

/// Maximum fraction of benign samples eligible for trimming (guards against collapsing the manifold).
const MAX_TRIM_FRACTION: f32 = 0.5;

/// Computes the deterministic `(1.0 - trim_fraction)` quantile threshold `tau` over finite benign
/// losses from the prior epoch. Returns `None` when trimming is disabled or fewer than 2 finite
/// benign losses exist.
pub fn compute_benign_trim_threshold(benign_losses: &[f32], trim_fraction: f32) -> Option<f32> {
    if !trim_fraction.is_finite() || trim_fraction <= 0.0 {
        return None;
    }
    let frac = f64::from(trim_fraction.clamp(0.0, MAX_TRIM_FRACTION));
    let mut finite: Vec<f32> = benign_losses
        .iter()
        .copied()
        .filter(|v| v.is_finite())
        .collect();
    if finite.len() < 2 {
        return None;
    }
    finite.sort_by(|a, b| a.total_cmp(b));
    let idx = (((finite.len() - 1) as f64) * (1.0 - frac)).floor() as usize;
    Some(finite[idx.min(finite.len() - 2)])
}

/// Returns `floor_weight` (clamped into `[0.0, 1.0]`) when a benign sample's prior-epoch loss
/// strictly exceeds `threshold`; otherwise returns `1.0`.
pub fn benign_trim_multiplier(
    prev_loss: Option<f32>,
    threshold: Option<f32>,
    floor_weight: f32,
) -> f32 {
    match (prev_loss, threshold) {
        (Some(loss), Some(thr))
            if loss.is_finite() && thr.is_finite() && loss > thr && floor_weight.is_finite() =>
        {
            floor_weight.clamp(0.0, 1.0)
        }
        _ => 1.0,
    }
}

/// Tracks per-sample unweighted prior-epoch losses and the active benign trim threshold.
#[derive(Debug, Clone)]
pub struct BenignTrimState {
    prev_losses: Vec<Option<f32>>,
    threshold: Option<f32>,
}

impl BenignTrimState {
    /// Allocates empty per-sample loss tracking for `num_samples` training rows.
    pub fn new(num_samples: usize) -> Self {
        Self {
            prev_losses: vec![None; num_samples],
            threshold: None,
        }
    }

    /// Recomputes the active benign quantile threshold for `epoch` using prior-epoch losses.
    pub fn begin_epoch(
        &mut self,
        epoch: usize,
        warmup_epochs: usize,
        trim_fraction: f32,
        samples: &[DatasetSample],
    ) {
        if epoch < warmup_epochs || !trim_fraction.is_finite() || trim_fraction <= 0.0 {
            self.threshold = None;
            return;
        }
        let benign_losses: Vec<f32> = samples
            .iter()
            .enumerate()
            .filter(|(_, s)| s.label == SentinelClass::Benign)
            .filter_map(|(idx, _)| self.prev_losses.get(idx).copied().flatten())
            .collect();
        self.threshold = compute_benign_trim_threshold(&benign_losses, trim_fraction);
    }

    /// Returns the trim multiplier for `sample_idx` (`1.0` for attacks or non-outlier benign rows).
    pub fn multiplier_for(&self, sample_idx: usize, is_benign: bool, floor_weight: f32) -> f32 {
        if !is_benign {
            return 1.0;
        }
        let prev = self.prev_losses.get(sample_idx).copied().flatten();
        benign_trim_multiplier(prev, self.threshold, floor_weight)
    }

    /// Records a sample's unweighted loss for use in the next epoch's quantile computation.
    pub fn record_loss(&mut self, sample_idx: usize, loss: f32) {
        if let Some(slot) = self.prev_losses.get_mut(sample_idx) {
            *slot = loss.is_finite().then_some(loss);
        }
    }
}
