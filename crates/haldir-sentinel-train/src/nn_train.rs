//! Multi-threaded deterministic mini-batch training loop using `std::thread::scope`.

use std::borrow::Cow;

use haldir_sentinel_proto::arch::WINDOW_LEN;
use haldir_sentinel_proto::features::STATUS_FLAGS_MASK;
use rand_chacha::ChaCha8Rng;
use rand_chacha::rand_core::{Rng, SeedableRng};

use crate::dataset::DatasetSample;
use crate::error::TrainError;
use crate::nn_bwd::backward_sample;
use crate::nn_fwd::forward_sample;
use crate::nn_optim::{AdamW, cosine_lr};
use crate::nn_params::ModelParams;

/// Hyperparameters for [`train_model`].
#[derive(Debug, Clone, Copy)]
pub struct TrainConfig {
    pub epochs: usize,
    pub batch_size: usize,
    pub lr: f32,
    pub weight_decay: f32,
    pub dropout: f32,
    pub ae_loss_weight: f32,
    pub label_smoothing: f32,
    pub status_dropout: f32,
    pub seed: u64,
    pub threads: usize,
}

impl Default for TrainConfig {
    fn default() -> Self {
        Self {
            epochs: 12,
            batch_size: 32,
            lr: 0.002,
            weight_decay: 0.01,
            dropout: 0.15,
            ae_loss_weight: 0.5,
            label_smoothing: 0.04,
            status_dropout: 0.50,
            seed: 42,
            threads: 0,
        }
    }
}

fn maybe_mask_status_flags(
    sample: &DatasetSample,
    status_dropout: f32,
    seed: u64,
) -> Cow<'_, DatasetSample> {
    let p = status_dropout.clamp(0.0, 1.0);
    if p <= 0.0 {
        return Cow::Borrowed(sample);
    }
    let mixed = seed
        .wrapping_mul(0xBF58_476D_1CE4_E5B9)
        .rotate_left(27)
        .wrapping_mul(0x94D0_49BB_1331_11EB);
    let draw = ((mixed >> 40) as f32) / ((1u64 << 24) as f32);
    if draw >= p {
        return Cow::Borrowed(sample);
    }
    let mut masked = sample.clone();
    let active = usize::from(masked.len).min(WINDOW_LEN);
    let keep_mask = !STATUS_FLAGS_MASK;
    for row in masked.events.iter_mut().take(active) {
        let flags = (row[31].max(0) as u32) & keep_mask;
        row[31] = flags as i16;
    }
    Cow::Owned(masked)
}

/// Summary metrics emitted after each epoch.
#[derive(Debug, Clone, Copy)]
pub struct EpochStats {
    pub epoch: usize,
    pub lr: f32,
    pub cls_loss: f32,
    pub ae_loss: f32,
    pub total_loss: f32,
    pub train_acc: f32,
}

fn class_balance_weights(samples: &[DatasetSample]) -> [f32; 4] {
    let mut counts = [0usize; 4];
    for s in samples {
        counts[usize::from(s.label.as_u8())] += 1;
    }
    let active_classes = counts.iter().filter(|&&c| c > 0).count().max(1) as f32;
    let total = samples.len() as f32;
    let mut weights = [1.0_f32; 4];
    for (slot, &c) in weights.iter_mut().zip(counts.iter()) {
        if c > 0 {
            *slot = (total / (active_classes * (c as f32))).clamp(0.25, 8.0);
        }
    }
    weights
}

fn shuffle_indices(indices: &mut [usize], rng: &mut ChaCha8Rng) {
    if indices.len() < 2 {
        return;
    }
    for i in (1..indices.len()).rev() {
        let j = (rng.next_u64() as usize) % (i + 1);
        indices.swap(i, j);
    }
}

/// Trains `DualHeadDilatedConvMlpV1` from scratch using deterministic chunked thread parallelism.
pub fn train_model(
    train_set: &[DatasetSample],
    cfg: &TrainConfig,
) -> Result<(ModelParams, Vec<EpochStats>), TrainError> {
    if train_set.is_empty() {
        return Err(TrainError::EmptyDataset("training set is empty"));
    }
    if cfg.epochs == 0 {
        return Err(TrainError::InvalidArg("epochs must be >= 1".to_owned()));
    }
    if cfg.batch_size == 0 {
        return Err(TrainError::InvalidArg("batch_size must be >= 1".to_owned()));
    }
    if !cfg.lr.is_finite() || cfg.lr <= 0.0 {
        return Err(TrainError::InvalidArg("lr must be finite and > 0".to_owned()));
    }
    let workers = if cfg.threads == 0 {
        std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1)
    } else {
        cfg.threads
    }
    .clamp(1, 32);

    let class_weights = class_balance_weights(train_set);
    let mut params = ModelParams::init_seeded(cfg.seed);
    let mut optim = AdamW::new(cfg.weight_decay);
    let mut rng = ChaCha8Rng::seed_from_u64(cfg.seed ^ 0xA5A5_5A5A_1234_5678);
    let mut order: Vec<usize> = (0..train_set.len()).collect();

    let batches_per_epoch = train_set.len().div_ceil(cfg.batch_size);
    let total_steps = cfg.epochs.saturating_mul(batches_per_epoch);
    let mut global_step = 0usize;
    let mut history = Vec::with_capacity(cfg.epochs);
    let mut accum_grads = ModelParams::zeros();

    for epoch in 0..cfg.epochs {
        shuffle_indices(&mut order, &mut rng);
        let (mut cls_sum, mut ae_sum, mut benign_cnt, mut correct) = (0.0_f64, 0.0_f64, 0usize, 0usize);
        let mut last_lr = cfg.lr;

        for batch in order.chunks(cfg.batch_size) {
            let lr = cosine_lr(cfg.lr, global_step, total_steps);
            last_lr = lr;
            let n_threads = workers.min(batch.len());
            let chunk_size = batch.len().div_ceil(n_threads);
            let expected_chunks = batch.chunks(chunk_size).count();
            let step_seed = cfg
                .seed
                .wrapping_add((global_step as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15));

            let partials: Vec<(ModelParams, f64, f64, usize, usize)> = std::thread::scope(|s| {
                let mut handles = Vec::with_capacity(expected_chunks);
                for (t_idx, chunk) in batch.chunks(chunk_size).enumerate() {
                    let params_ref = &params;
                    handles.push(s.spawn(move || {
                        let mut local_grads = ModelParams::zeros();
                        let (mut c_sum, mut a_sum, mut b_cnt, mut corr) = (0.0_f64, 0.0_f64, 0usize, 0usize);
                        for (local_i, &s_idx) in chunk.iter().enumerate() {
                            let d_seed = step_seed
                                .wrapping_add((t_idx as u64) << 32)
                                .wrapping_add(local_i as u64);
                            let sample = maybe_mask_status_flags(
                                &train_set[s_idx],
                                cfg.status_dropout,
                                d_seed ^ 0x517C_C1B7_2722_0A95,
                            );
                            let cache = forward_sample(params_ref, &sample, cfg.dropout, d_seed);
                            let pred = cache
                                .probs
                                .iter()
                                .enumerate()
                                .skip(1)
                                .fold((0usize, cache.probs[0]), |best, (k, &p)| {
                                    if p > best.1 { (k, p) } else { best }
                                })
                                .0;
                            if pred == usize::from(sample.label.as_u8()) {
                                corr += 1;
                            }
                            let cw = class_weights[usize::from(sample.label.as_u8())];
                            let (cl, al) = backward_sample(
                                params_ref,
                                &sample,
                                &cache,
                                cw,
                                cfg.ae_loss_weight,
                                cfg.label_smoothing,
                                &mut local_grads,
                            );
                            c_sum += f64::from(cl);
                            if sample.label.as_u8() == 0 {
                                a_sum += f64::from(al);
                                b_cnt += 1;
                            }
                        }
                        (local_grads, c_sum, a_sum, b_cnt, corr)
                    }));
                }
                handles
                    .into_iter()
                    .filter_map(|h| h.join().ok())
                    .collect()
            });

            if partials.len() != expected_chunks {
                return Err(TrainError::NonFiniteLoss { epoch: epoch + 1 });
            }
            accum_grads.zero_fill();
            for (lg, cs, as_, bc, corr) in partials {
                accum_grads.add_assign(&lg);
                cls_sum += cs;
                ae_sum += as_;
                benign_cnt += bc;
                correct += corr;
            }
            accum_grads.scale_assign(1.0_f32 / (batch.len() as f32));
            optim.step(&mut params, &mut accum_grads, lr);
            global_step += 1;
        }

        let cls_avg = (cls_sum / (train_set.len() as f64)) as f32;
        let ae_avg = if benign_cnt > 0 {
            (ae_sum / (benign_cnt as f64)) as f32
        } else {
            0.0
        };
        let total = cls_avg + ae_avg;
        if !total.is_finite() {
            return Err(TrainError::NonFiniteLoss { epoch: epoch + 1 });
        }
        history.push(EpochStats {
            epoch: epoch + 1,
            lr: last_lr,
            cls_loss: cls_avg,
            ae_loss: ae_avg,
            total_loss: total,
            train_acc: (correct as f32) / (train_set.len() as f32),
        });
    }

    Ok((params, history))
}
