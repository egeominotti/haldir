use std::sync::Arc;

use arc_swap::ArcSwap;

use crate::pq_sign::PqSigningKeyPair;

/// Signing material for outgoing requests, handed to every driver and peer client on hot-reload
/// (`SIGHUP`). A field left `None` (or an empty secret) keeps the one in use.
#[derive(Clone, Copy, Default)]
pub struct OutboundSecrets<'a> {
    pub peer: Option<&'a [u8]>,
    pub webhook: Option<&'a [u8]>,
    pub ml_dsa: Option<&'a Arc<PqSigningKeyPair>>,
}

/// The keys one request is signed with.
#[derive(Clone)]
pub(crate) struct SigningKeys {
    pub(crate) hmac: Vec<u8>,
    pub(crate) ml_dsa: Option<Arc<PqSigningKeyPair>>,
}

/// [`SigningKeys`] that can be replaced while requests are being signed. Take one [`Self::load`]
/// per request, so that both of its signatures come from the same generation.
pub(crate) struct RotatingKeys(ArcSwap<SigningKeys>);

impl RotatingKeys {
    pub(crate) fn new(hmac: Vec<u8>, ml_dsa: Option<Arc<PqSigningKeyPair>>) -> Self {
        Self(ArcSwap::from_pointee(SigningKeys { hmac, ml_dsa }))
    }

    pub(crate) fn load(&self) -> Arc<SigningKeys> {
        self.0.load_full()
    }

    pub(crate) fn rotate(&self, hmac: Option<&[u8]>, ml_dsa: Option<&Arc<PqSigningKeyPair>>) {
        self.0.rcu(|current| {
            let mut next = SigningKeys::clone(current);
            if let Some(hmac) = hmac.filter(|key| !key.is_empty()) {
                next.hmac = hmac.to_vec();
            }
            if let Some(ml_dsa) = ml_dsa {
                next.ml_dsa = Some(Arc::clone(ml_dsa));
            }
            next
        });
    }
}
