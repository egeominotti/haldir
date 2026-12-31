use ipnet::IpNet;

use super::{DriverRelease, OutboxRow, ReleaseResult, SqliteStore, StorageError, StoreMsg};

/// How the entries that enforcement drivers keep are taken back.
impl SqliteStore {
    /// [`SqliteStore::unban_cidr`] at `unbanned_at_ms`, the time at which the ban table lifted its
    /// own rule: a ban issued later is a new one, and is saved.
    pub async fn unban_at_async(&self, target: IpNet, unbanned_at_ms: u64) -> Result<usize, StorageError> {
        self.call_async(|reply| StoreMsg::Unban { target, unbanned_at_ms, reply }).await
    }

    /// The most recent `limit` unbanned addresses (as /32 or /128) and networks, with the time.
    pub fn load_unbans(&self, limit: usize) -> Result<Vec<(IpNet, u64)>, StorageError> {
        self.call_sync(|reply| StoreMsg::LoadUnbans { limit, reply })
    }

    /// The most recent `limit` unbanned addresses (as /32 or /128) and networks, with the time.
    pub async fn load_unbans_async(&self, limit: usize) -> Result<Vec<(IpNet, u64)>, StorageError> {
        self.call_async(|reply| StoreMsg::LoadUnbans { limit, reply }).await
    }

    /// Whether the command of `row` is still saved; an unban may have removed it since it was read.
    /// `release` names a driver that is about to make an entry without an end of its own, the target
    /// and the end of the ban: that the entry has to go then is saved in the same transaction.
    pub async fn confirm_command_async(
        &self,
        row: &OutboxRow,
        release: Option<(&'static str, IpNet, u64)>,
    ) -> Result<bool, StorageError> {
        let (id, created_at_ms) = (row.id, row.created_at_ms);
        self.call_async(|reply| StoreMsg::ConfirmCommand { id, created_at_ms, release, reply }).await
    }

    /// Up to `limit` releases that `driver` has to carry out at `now_ms`, those of unbans first.
    pub async fn due_releases_async(
        &self,
        driver: &'static str,
        now_ms: u64,
        limit: usize,
    ) -> Result<Vec<DriverRelease>, StorageError> {
        self.call_async(|reply| StoreMsg::DueReleases { driver, now_ms, limit, reply }).await
    }

    /// All releases saved for `target`, by driver.
    pub async fn releases_of_async(&self, target: IpNet) -> Result<Vec<DriverRelease>, StorageError> {
        self.call_async(|reply| StoreMsg::ReleasesOf { target, reply }).await
    }

    /// Saves what came of releases, given by [`DriverRelease::id`]. One that was asked for again
    /// meanwhile has another id and stays.
    pub async fn settle_releases_async(
        &self,
        results: Vec<(i64, ReleaseResult)>,
    ) -> Result<(), StorageError> {
        self.call_async(|reply| StoreMsg::SettleReleases { results, reply }).await
    }

    /// The bans of this node, not of its peers, that are in force at `now_ms`, delivered or not.
    pub async fn list_own_bans_async(&self, now_ms: u64) -> Result<Vec<OutboxRow>, StorageError> {
        self.call_async(|reply| StoreMsg::ListOwnBans { now_ms, reply }).await
    }

    /// Dates the bans issued after `latest_ms`, while the clock was ahead, to `now_ms`: they last for
    /// their own time from then on, also in the drivers. What is to be tried again only after
    /// `latest_retry_ms` is due now. Returns the number of bans.
    pub async fn correct_future_dates_async(
        &self,
        now_ms: u64,
        latest_ms: u64,
        latest_retry_ms: u64,
    ) -> Result<usize, StorageError> {
        let correct = |reply| StoreMsg::CorrectFutureDates { now_ms, latest_ms, latest_retry_ms, reply };
        self.call_async(correct).await
    }
}
