//! Deleting decisions from a CrowdSec LAPI.

use std::future::Future;
use std::pin::Pin;

use haldir_core::EnforcementCommand;
use reqwest::{Method, Url};

use super::{CROWDSEC_SCENARIO, CrowdSecLapiEnforcer};
use crate::EnforceError;
use crate::entries::{EntryKeeper, Release, StillBanned};

impl EntryKeeper for CrowdSecLapiEnforcer {
    fn keeps(&self, cmd: &EnforcementCommand) -> bool {
        self.decision(cmd).is_some()
    }

    /// Each takes two requests, one after the other.
    fn batch(&self) -> usize {
        50
    }

    /// Only decisions of the scenario that Haldir reports are deleted. An address can have one as an
    /// address and one as a /32 or /128. The answer for none at all is a success, too.
    fn release<'a>(
        &'a self,
        releases: &'a [Release],
    ) -> Pin<Box<dyn Future<Output = Result<StillBanned, EnforceError>> + Send + 'a>> {
        Box::pin(async move {
            for release in releases {
                let net = release.target;
                let host = (net.prefix_len() == net.max_prefix_len()).then(|| net.addr().to_string());
                for value in host.into_iter().chain([net.to_string()]) {
                    let params = [("value", value.as_str()), ("scenario", CROWDSEC_SCENARIO)];
                    let url = Url::parse_with_params(&self.decisions_url, params).map_err(|err| {
                        EnforceError::InvalidConfig(format!("invalid CrowdSec decisions URL: {err}"))
                    })?;
                    self.auth.send(&self.client, &Method::DELETE, url.as_str(), Vec::new()).await?;
                }
            }
            Ok(Vec::new())
        })
    }
}
