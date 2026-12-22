//! Training configuration, epoch metrics, and fail-closed hyperparameter validation.

use crate::error::TrainError;

/// Hyperparameters for [`crate::nn_train::train_model`].
#[derive(Debug, Clone, Copy)]
pub struct TrainConfig {
    pub epochs: usize,
    pub batch_size: usize,
    pub lr: f32,
    pub weight_decay: f32,
    pub dropout: f32,
    pub ae_loss_weight: f32,
    pub ae_oe_weight: f32,
    pub ae_oe_margin: f32,
    pub label_smoothing: f32,
    pub status_dropout: f32,
    pub proxy_header_jitter: bool,
    pub timing_jitter: bool,
    pub shortcut_dropout: f32,
    pub dro_eta: f32,
    pub trim_fraction: f32,
    pub trim_warmup_epochs: usize,
    pub trim_floor_weight: f32,
    pub qat_epochs: usize,
    pub seed: u64,
    pub threads: usize,
}

impl Default for TrainConfig {
    fn default() -> Self {
        Self {
            epochs: 12, batch_size: 32, lr: 0.002, weight_decay: 0.01, dropout: 0.15,
            ae_loss_weight: 0.5, ae_oe_weight: 0.25, ae_oe_margin: 2.0, label_smoothing: 0.04,
            status_dropout: 0.50, proxy_header_jitter: true, timing_jitter: true, shortcut_dropout: 0.12,
            dro_eta: 0.05, trim_fraction: 0.02, trim_warmup_epochs: 2, trim_floor_weight: 0.10,
            qat_epochs: 3, seed: 42, threads: 0,
        }
    }
}

/// Summary metrics emitted after each epoch.
#[derive(Debug, Clone, Copy)]
pub struct EpochStats {
    pub epoch: usize,
    pub lr: f32,
    pub cls_loss: f32,
    pub ae_loss: f32,
    pub oe_loss: f32,
    pub total_loss: f32,
    pub train_acc: f32,
    pub trimmed_benign: usize,
    pub qat_active: bool,
    pub max_domain_weight: f32,
}

/// Validates training hyperparameters fail-closed before reading datasets or running epochs.
/// `0.0` stays valid on v4 regularization knobs as the documented ablation disable value.
pub fn validate_train_config(cfg: &TrainConfig) -> Result<(), TrainError> {
    if cfg.epochs == 0 {
        return Err(TrainError::InvalidArg("epochs must be >= 1".to_owned()));
    }
    if cfg.batch_size == 0 {
        return Err(TrainError::InvalidArg("batch_size must be >= 1".to_owned()));
    }
    if !cfg.lr.is_finite() || cfg.lr <= 0.0 {
        return Err(TrainError::InvalidArg("lr must be finite and > 0".to_owned()));
    }
    if !(cfg.ae_oe_weight.is_finite() && cfg.ae_oe_weight >= 0.0) {
        return Err(TrainError::InvalidArg("ae_oe_weight must be finite and >= 0".to_owned()));
    }
    if !(cfg.ae_oe_margin.is_finite() && cfg.ae_oe_margin >= 0.0) {
        return Err(TrainError::InvalidArg("ae_oe_margin must be finite and >= 0".to_owned()));
    }
    if !(cfg.dro_eta.is_finite() && cfg.dro_eta >= 0.0) {
        return Err(TrainError::InvalidArg("dro_eta must be finite and >= 0".to_owned()));
    }
    if !(cfg.trim_fraction.is_finite() && (0.0..=0.5).contains(&cfg.trim_fraction)) {
        return Err(TrainError::InvalidArg("trim_fraction must be finite and in [0.0, 0.5]".to_owned()));
    }
    if !(cfg.trim_floor_weight.is_finite() && (0.0..=1.0).contains(&cfg.trim_floor_weight)) {
        return Err(TrainError::InvalidArg("trim_floor_weight must be finite and in [0.0, 1.0]".to_owned()));
    }
    if !(cfg.shortcut_dropout.is_finite() && (0.0..=1.0).contains(&cfg.shortcut_dropout)) {
        return Err(TrainError::InvalidArg("shortcut_dropout must be finite and in [0.0, 1.0]".to_owned()));
    }
    Ok(())
}
