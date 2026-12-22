//! Multi-threaded deterministic mini-batch training loop with OE, GroupDRO, PU trim, and QAT.

use haldir_sentinel_proto::arch::{AE_TARGET_DIM, NUM_CLASSES};
use rand_chacha::ChaCha8Rng;
use rand_chacha::rand_core::{Rng, SeedableRng};

use crate::augment::{AugmentConfig, DomainWeights, NUM_DOMAINS, augment_sample, sample_domain_id};
use crate::dataset::DatasetSample;
use crate::error::TrainError;
use crate::nn_bwd::{AeLossConfig, backward_sample_with_ae};
use crate::nn_fwd::{ForwardCache, forward_sample};
use crate::nn_optim::{AdamW, cosine_lr};
use crate::nn_params::ModelParams;
use crate::pu_trim::BenignTrimState;
use crate::qat::{fake_quantize_params, qat_is_active};

const MICRO_CHUNK_SIZE: usize = 4;

/// Hyperparameters for [`train_model`].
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

struct BatchCtx<'a> {
    train_set: &'a [DatasetSample],
    domains: &'a [usize],
    class_weights: [f32; 4],
    domain_weights: &'a DomainWeights,
    trim_state: &'a BenignTrimState,
    params: &'a ModelParams,
    cfg: &'a TrainConfig,
    aug_cfg: AugmentConfig,
    step_seed: u64,
}

#[derive(Default)]
struct EpochAccum {
    cls_sum: f64,
    ae_sum: f64,
    oe_sum: f64,
    benign_cnt: usize,
    attack_cnt: usize,
    correct: usize,
    trimmed_benign: usize,
}

struct ChunkResult {
    grads: ModelParams,
    stats: EpochAccum,
    sample_losses: Vec<(usize, usize, f32)>,
}

fn class_balance_weights(samples: &[DatasetSample]) -> [f32; 4] {
    let mut counts = [0usize; 4];
    for s in samples { counts[usize::from(s.label.as_u8())] += 1; }
    let active_classes = counts.iter().filter(|&&c| c > 0).count().max(1) as f32;
    let total = samples.len() as f32;
    let mut weights = [1.0_f32; 4];
    for (slot, &c) in weights.iter_mut().zip(counts.iter()) {
        if c > 0 { *slot = (total / (active_classes * (c as f32))).clamp(0.25, 8.0); }
    }
    weights
}

fn shuffle_indices(indices: &mut [usize], rng: &mut ChaCha8Rng) {
    if indices.len() < 2 { return; }
    for i in (1..indices.len()).rev() { indices.swap(i, (rng.next_u64() as usize) % (i + 1)); }
}

fn unweighted_sample_loss(cache: &ForwardCache, label: usize, w: (f32, f32), l: (f32, f32), cfg: &TrainConfig) -> f32 {
    let ((effective_cw, trim_mult), (cl, al)) = (w, l);
    let raw_cls = if effective_cw > 0.0 {
        cl / effective_cw
    } else {
        let eps = cfg.label_smoothing.clamp(0.0, 0.2);
        let off = eps / ((NUM_CLASSES - 1) as f32);
        (0..NUM_CLASSES).fold(0.0_f32, |acc, k| acc - (if k == label { 1.0 - eps } else { off }) * cache.probs[k].max(1e-12).ln())
    };
    let raw_ae = if label != 0 {
        al
    } else if trim_mult > 0.0 {
        al / trim_mult
    } else if cfg.ae_loss_weight > 0.0 {
        cfg.ae_loss_weight * cache.ae_pred.iter().zip(cache.ae_target.iter()).map(|(&p, &t)| (p - t) * (p - t)).sum::<f32>()
            / (AE_TARGET_DIM as f32)
    } else {
        0.0
    };
    raw_cls + raw_ae
}

fn run_micro_chunk(ctx: &BatchCtx<'_>, mc: &[usize], mc_base: usize) -> ChunkResult {
    let mut local_grads = ModelParams::zeros();
    let mut stats = EpochAccum::default();
    let mut sample_losses = Vec::with_capacity(mc.len());

    for (local_i, &s_idx) in mc.iter().enumerate() {
        let batch_pos = mc_base + local_i;
        let d_seed = ctx.step_seed.wrapping_add((batch_pos as u64).wrapping_mul(0xBF58_476D_1CE4_E5B9));
        let sample = augment_sample(&ctx.train_set[s_idx], &ctx.aug_cfg, d_seed ^ 0x517C_C1B7_2722_0A95);
        let cache = forward_sample(ctx.params, &sample, ctx.cfg.dropout, d_seed);
        let label = usize::from(sample.label.as_u8());
        let is_benign = label == 0;
        let pred = cache.probs.iter().enumerate().skip(1)
            .fold((0usize, cache.probs[0]), |best, (k, &p)| if p > best.1 { (k, p) } else { best }).0;
        stats.correct += usize::from(pred == label);

        let domain = ctx.domains[s_idx];
        let trim_mult = ctx.trim_state.multiplier_for(s_idx, is_benign, ctx.cfg.trim_floor_weight);
        stats.trimmed_benign += usize::from(is_benign && trim_mult < 1.0);
        let effective_cw = ctx.class_weights[label] * ctx.domain_weights.weight_for(domain) * trim_mult;
        let ae_cfg = AeLossConfig {
            ae_weight: ctx.cfg.ae_loss_weight * trim_mult,
            oe_weight: ctx.cfg.ae_oe_weight,
            oe_margin: ctx.cfg.ae_oe_margin,
        };
        let (cl, al) = backward_sample_with_ae(
            ctx.params, &sample, &cache, effective_cw, ae_cfg, ctx.cfg.label_smoothing, &mut local_grads,
        );
        sample_losses.push((s_idx, domain, unweighted_sample_loss(&cache, label, (effective_cw, trim_mult), (cl, al), ctx.cfg)));
        stats.cls_sum += f64::from(cl);
        if is_benign {
            stats.ae_sum += f64::from(al);
            stats.benign_cnt += 1;
        } else {
            stats.oe_sum += f64::from(al);
            stats.attack_cnt += 1;
        }
    }
    ChunkResult { grads: local_grads, stats, sample_losses }
}

fn validate_config(train_set: &[DatasetSample], cfg: &TrainConfig) -> Result<usize, TrainError> {
    if train_set.is_empty() { return Err(TrainError::EmptyDataset("training set is empty")); }
    if cfg.epochs == 0 { return Err(TrainError::InvalidArg("epochs must be >= 1".to_owned())); }
    if cfg.batch_size == 0 { return Err(TrainError::InvalidArg("batch_size must be >= 1".to_owned())); }
    if !cfg.lr.is_finite() || cfg.lr <= 0.0 { return Err(TrainError::InvalidArg("lr must be finite and > 0".to_owned())); }
    let auto_threads = || std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1);
    Ok((if cfg.threads == 0 { auto_threads() } else { cfg.threads }).clamp(1, 32))
}

fn run_batch_waves(
    ctx: &BatchCtx<'_>,
    batch: &[usize],
    wave_len: usize,
    epoch: usize,
    accum_grads: &mut ModelParams,
    epoch_acc: &mut EpochAccum,
) -> Result<Vec<(usize, usize, f32)>, TrainError> {
    let mut batch_losses = Vec::with_capacity(batch.len());
    for (wave_idx, wave) in batch.chunks(wave_len).enumerate() {
        let wave_base = wave_idx * wave_len;
        let chunks: Vec<(usize, &[usize])> = wave
            .chunks(MICRO_CHUNK_SIZE)
            .enumerate()
            .map(|(i, mc)| (wave_base + i * MICRO_CHUNK_SIZE, mc))
            .collect();
        let results = if let [only] = chunks.as_slice() {
            vec![run_micro_chunk(ctx, only.1, only.0)]
        } else {
            std::thread::scope(|s| {
                let handles: Vec<_> = chunks.iter().map(|&(b, mc)| s.spawn(move || run_micro_chunk(ctx, mc, b))).collect();
                handles.into_iter().filter_map(|h| h.join().ok()).collect()
            })
        };
        if results.len() != chunks.len() { return Err(TrainError::NonFiniteLoss { epoch: epoch + 1 }); }
        for r in results {
            accum_grads.add_assign(&r.grads);
            epoch_acc.cls_sum += r.stats.cls_sum;
            epoch_acc.ae_sum += r.stats.ae_sum;
            epoch_acc.oe_sum += r.stats.oe_sum;
            epoch_acc.benign_cnt += r.stats.benign_cnt;
            epoch_acc.attack_cnt += r.stats.attack_cnt;
            epoch_acc.correct += r.stats.correct;
            epoch_acc.trimmed_benign += r.stats.trimmed_benign;
            batch_losses.extend(r.sample_losses);
        }
    }
    Ok(batch_losses)
}

/// Trains `DualHeadDilatedConvMlpV1` from scratch with bit-exact thread-count determinism.
pub fn train_model(train_set: &[DatasetSample], cfg: &TrainConfig) -> Result<(ModelParams, Vec<EpochStats>), TrainError> {
    let workers = validate_config(train_set, cfg)?;
    let class_weights = class_balance_weights(train_set);
    let domains: Vec<usize> = train_set.iter().map(sample_domain_id).collect();
    let mut domain_weights = DomainWeights::new();
    let mut trim_state = BenignTrimState::new(train_set.len());
    let aug_cfg = AugmentConfig {
        status_dropout: cfg.status_dropout,
        proxy_header_jitter: cfg.proxy_header_jitter,
        timing_jitter: cfg.timing_jitter,
        shortcut_dropout: cfg.shortcut_dropout,
    };
    let mut params = ModelParams::init_seeded(cfg.seed);
    let mut optim = AdamW::new(cfg.weight_decay);
    let mut rng = ChaCha8Rng::seed_from_u64(cfg.seed ^ 0xA5A5_5A5A_1234_5678);
    let mut order: Vec<usize> = (0..train_set.len()).collect();
    let total_steps = cfg.epochs.saturating_mul(train_set.len().div_ceil(cfg.batch_size));
    let (mut global_step, mut history, mut accum_grads) = (0usize, Vec::with_capacity(cfg.epochs), ModelParams::zeros());
    let wave_len = MICRO_CHUNK_SIZE.saturating_mul(workers);

    for epoch in 0..cfg.epochs {
        trim_state.begin_epoch(epoch, cfg.trim_warmup_epochs, cfg.trim_fraction, train_set);
        let qat_active = qat_is_active(epoch, cfg.epochs, cfg.qat_epochs);
        shuffle_indices(&mut order, &mut rng);
        let mut epoch_acc = EpochAccum::default();
        let (mut dom_loss_sums, mut dom_counts) = ([0.0_f64; NUM_DOMAINS], [0usize; NUM_DOMAINS]);
        let mut last_lr = cfg.lr;

        for batch in order.chunks(cfg.batch_size) {
            let lr = cosine_lr(cfg.lr, global_step, total_steps);
            last_lr = lr;
            let step_seed = cfg.seed.wrapping_add((global_step as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15));
            let q_params = qat_active.then(|| fake_quantize_params(&params));
            accum_grads.zero_fill();
            let batch_losses = {
                let ctx = BatchCtx {
                    train_set, domains: &domains, class_weights, domain_weights: &domain_weights,
                    trim_state: &trim_state, params: q_params.as_ref().unwrap_or(&params), cfg, aug_cfg, step_seed,
                };
                run_batch_waves(&ctx, batch, wave_len, epoch, &mut accum_grads, &mut epoch_acc)?
            };
            for (s_idx, dom, raw_loss) in batch_losses {
                trim_state.record_loss(s_idx, raw_loss);
                if raw_loss.is_finite() {
                    dom_loss_sums[dom] += f64::from(raw_loss);
                    dom_counts[dom] += 1;
                }
            }
            accum_grads.scale_assign(1.0_f32 / (batch.len() as f32));
            optim.step(&mut params, &mut accum_grads, lr);
            global_step += 1;
        }

        domain_weights.update(&dom_loss_sums, &dom_counts, cfg.dro_eta);
        let max_domain_weight = (0..NUM_DOMAINS).map(|d| domain_weights.weight_for(d)).fold(0.0_f32, f32::max);
        let cls_avg = (epoch_acc.cls_sum / (train_set.len() as f64)) as f32;
        let ae_avg = if epoch_acc.benign_cnt > 0 { (epoch_acc.ae_sum / (epoch_acc.benign_cnt as f64)) as f32 } else { 0.0 };
        let oe_avg = if epoch_acc.attack_cnt > 0 { (epoch_acc.oe_sum / (epoch_acc.attack_cnt as f64)) as f32 } else { 0.0 };
        let total = cls_avg + ae_avg + oe_avg;
        if !total.is_finite() { return Err(TrainError::NonFiniteLoss { epoch: epoch + 1 }); }
        history.push(EpochStats {
            epoch: epoch + 1, lr: last_lr, cls_loss: cls_avg, ae_loss: ae_avg, oe_loss: oe_avg,
            total_loss: total, train_acc: (epoch_acc.correct as f32) / (train_set.len() as f32),
            trimmed_benign: epoch_acc.trimmed_benign, qat_active, max_domain_weight,
        });
    }
    Ok((params, history))
}
