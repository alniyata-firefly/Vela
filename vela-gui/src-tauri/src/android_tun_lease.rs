use std::{
    any::Any,
    sync::{Arc, Mutex, MutexGuard, OnceLock, Weak},
};

use tokio::sync::watch;
use uuid::Uuid;

/// Identifies one native VPN request, including any installation still pending.
pub(super) struct AndroidTunLease {
    pub(super) instance_id: Uuid,
    pub(super) request_id: String,
    cancelled: watch::Sender<bool>,
    instance: OnceLock<Weak<dyn Any + Send + Sync>>,
    members: Mutex<Vec<Weak<dyn Any + Send + Sync>>>,
}

impl AndroidTunLease {
    pub(super) fn bind_instance<T: Any + Send + Sync>(&self, instance: &Arc<T>) -> bool {
        let instance: Arc<dyn Any + Send + Sync> = instance.clone();
        self.instance.set(Arc::downgrade(&instance)).is_ok()
    }

    pub(super) fn bind_member<T: Any + Send + Sync>(&self, instance: &Arc<T>) {
        let instance: Arc<dyn Any + Send + Sync> = instance.clone();
        let mut members = self.members.lock().unwrap_or_else(|p| p.into_inner());
        if !members
            .iter()
            .filter_map(Weak::upgrade)
            .any(|existing| Arc::ptr_eq(&existing, &instance))
        {
            members.push(Arc::downgrade(&instance));
        }
    }

    pub(super) fn retain_members<T: Any + Send + Sync>(&self, keep: &[Arc<T>]) {
        let mut members = self.members.lock().unwrap_or_else(|p| p.into_inner());
        members.retain(|weak| {
            weak.upgrade()
                .and_then(|arc| arc.downcast::<T>().ok())
                .is_some_and(|existing| keep.iter().any(|k| Arc::ptr_eq(k, &existing)))
        });
    }
    pub(super) fn bound_members<T: Any + Send + Sync>(&self) -> Vec<Arc<T>> {
        self.members
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .filter_map(|weak| weak.upgrade()?.downcast::<T>().ok())
            .collect()
    }
    pub(super) fn bound_instance<T: Any + Send + Sync>(&self) -> Option<Arc<T>> {
        self.instance.get()?.upgrade()?.downcast::<T>().ok()
    }

    pub(super) fn matches_instance<T: Any + Send + Sync>(&self, instance: &Arc<T>) -> bool {
        self.bound_instance::<T>()
            .is_some_and(|bound| Arc::ptr_eq(&bound, instance))
    }

    pub(super) fn is_cancelled(&self) -> bool {
        *self.cancelled.borrow()
    }

    /// Observes cancellation even when it happened before this future was polled.
    pub(super) async fn cancelled(&self) {
        let mut receiver = self.cancelled.subscribe();
        loop {
            if *receiver.borrow_and_update() {
                return;
            }
            if receiver.changed().await.is_err() {
                return;
            }
        }
    }

    fn cancel(&self) {
        // Unlike send(), this preserves cancellation without any live receiver.
        self.cancelled.send_replace(true);
    }
}

/// Coordinates request identity; the caller owns NIC cleanup and its lock.
///
/// Cancellation deliberately retains the current lease until cleanup finishes.
/// That allows native callbacks to invalidate a pending install immediately,
/// while cleanup later compares the exact lease under the instance mutation lock.
pub(super) struct AndroidTunLeases {
    current: Mutex<Option<Arc<AndroidTunLease>>>,
}

impl AndroidTunLeases {
    pub(super) const fn new() -> Self {
        Self {
            current: Mutex::new(None),
        }
    }

    fn lock_current(&self) -> MutexGuard<'_, Option<Arc<AndroidTunLease>>> {
        self.current
            .lock()
            .unwrap_or_else(|error| error.into_inner())
    }

    pub(super) fn current(&self) -> Option<Arc<AndroidTunLease>> {
        self.lock_current().clone()
    }

    pub(super) fn begin(&self, instance_id: Uuid, request_id: String) -> Arc<AndroidTunLease> {
        let (cancelled, _) = watch::channel(false);
        let lease = Arc::new(AndroidTunLease {
            instance_id,
            request_id,
            cancelled,
            instance: OnceLock::new(),
            members: Mutex::new(Vec::new()),
        });
        if let Some(previous) = self.lock_current().replace(lease.clone()) {
            previous.cancel();
        }
        lease
    }

    /// Invalidates only the request described by a native stop snapshot.
    pub(super) fn cancel_matching(
        &self,
        instance_id: Uuid,
        request_id: &str,
    ) -> Option<Arc<AndroidTunLease>> {
        let current = self.lock_current();
        let lease = current.as_ref()?;
        if lease.instance_id != instance_id || lease.request_id != request_id {
            return None;
        }
        lease.cancel();
        Some(lease.clone())
    }

    /// Invalidates the current lease if its request id matches (used when a
    /// native revocation snapshot carries `pending_request_id` after an
    /// in-place reconfigure promoted the lease before `finalizeReconfigure`).
    pub(super) fn cancel_matching_request_id(
        &self,
        request_id: &str,
    ) -> Option<Arc<AndroidTunLease>> {
        let current = self.lock_current();
        let lease = current.as_ref()?;
        if lease.request_id != request_id {
            return None;
        }
        lease.cancel();
        Some(lease.clone())
    }

    /// Invalidates whatever lease is currently active (e.g. OS-wide `system_revoked`).
    pub(super) fn cancel_current(&self) -> Option<Arc<AndroidTunLease>> {
        let current = self.lock_current();
        let lease = current.as_ref()?;
        lease.cancel();
        Some(lease.clone())
    }

    /// Identity only: a cancelled current lease must still be eligible for cleanup.
    pub(super) fn is_current(&self, lease: &Arc<AndroidTunLease>) -> bool {
        self.lock_current()
            .as_ref()
            .is_some_and(|current| Arc::ptr_eq(current, lease))
    }

    /// Call after cleanup while holding the caller's instance mutation lock.
    /// A late completion for an older request never clears a newer owner.
    pub(super) fn finish_if_current(&self, lease: &Arc<AndroidTunLease>) -> bool {
        let mut current = self.lock_current();
        if !current
            .as_ref()
            .is_some_and(|candidate| Arc::ptr_eq(candidate, lease))
        {
            return false;
        }
        lease.cancel();
        current.take();
        true
    }

    /// Promotes the current lease identity in-place during Android make-before-break
    /// `reconfigure_tun_fd`, carrying over all live bound members WITHOUT cancelling
    /// or detaching the previous lease.
    pub(super) fn replace_in_place<T: Any + Send + Sync>(
        &self,
        expected_previous: Option<&Arc<AndroidTunLease>>,
        instance_id: Uuid,
        request_id: String,
        primary: &Arc<T>,
        members: &[Arc<T>],
    ) -> Result<Arc<AndroidTunLease>, ()> {
        let mut current = self.lock_current();
        if let Some(prev) = expected_previous {
            let still_current = current
                .as_ref()
                .is_some_and(|cur| Arc::ptr_eq(cur, prev) && !cur.is_cancelled());
            if !still_current {
                return Err(());
            }
        }
        let (cancelled, _) = watch::channel(false);
        let next = Arc::new(AndroidTunLease {
            instance_id,
            request_id,
            cancelled,
            instance: OnceLock::new(),
            members: Mutex::new(Vec::new()),
        });
        let _ = next.bind_instance(primary);
        let mut seen: Vec<Arc<T>> = Vec::new();
        if let Some(old) = current.as_ref() {
            for existing in old.bound_members::<T>() {
                if !seen.iter().any(|s| Arc::ptr_eq(s, &existing)) {
                    next.bind_member(&existing);
                    seen.push(existing);
                }
            }
        }
        for member in members {
            if !seen.iter().any(|s| Arc::ptr_eq(s, member)) {
                next.bind_member(member);
                seen.push(member.clone());
            }
        }
        *current = Some(next.clone());
        Ok(next)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{ErrorKind, Read},
        os::{fd::OwnedFd, unix::net::UnixStream},
        time::Duration,
    };

    fn instance(value: u128) -> Uuid {
        Uuid::from_u128(value)
    }

    fn resource() -> (OwnedFd, UnixStream) {
        let (owned, observer) = UnixStream::pair().unwrap();
        observer.set_nonblocking(true).unwrap();
        (owned.into(), observer)
    }

    fn assert_open(observer: &mut UnixStream) {
        assert_eq!(
            observer.read(&mut [0]).unwrap_err().kind(),
            ErrorKind::WouldBlock
        );
    }

    fn assert_closed(observer: &mut UnixStream) {
        assert_eq!(observer.read(&mut [0]).unwrap(), 0);
    }

    #[test]
    fn replacement_cancels_the_previous_generation_and_old_cleanup_cannot_finish_new_owner() {
        let leases = AndroidTunLeases::new();
        let old = leases.begin(instance(1), "request-a".into());
        let next = leases.begin(instance(1), "request-b".into());
        assert!(old.is_cancelled());
        assert!(!leases.is_current(&old));
        assert!(!leases.finish_if_current(&old));
        assert!(leases.is_current(&next));
        assert!(Arc::ptr_eq(&leases.current().unwrap(), &next));
        assert!(!next.is_cancelled());
    }

    #[test]
    fn same_uuid_replacement_is_not_the_core_instance_bound_to_the_lease() {
        let leases = AndroidTunLeases::new();
        let original = Arc::new(instance(1));
        let replacement = Arc::new(instance(1));
        let lease = leases.begin(instance(1), "request-a".into());
        assert!(lease.bind_instance(&original));
        assert!(lease.matches_instance(&original));
        assert!(!lease.matches_instance(&replacement));
        assert!(!lease.bind_instance(&replacement));
        drop(original);
        assert!(lease.bound_instance::<Uuid>().is_none());
        assert!(!lease.matches_instance(&replacement));
    }

    #[test]
    fn stale_core_cleanup_releases_only_its_bound_resource() {
        let leases = AndroidTunLeases::new();
        let (old_fd, mut old_observer) = resource();
        let (new_fd, mut new_observer) = resource();
        let original = Arc::new(Mutex::new(Some(old_fd)));
        let replacement = Arc::new(Mutex::new(Some(new_fd)));
        let lease = leases.begin(instance(1), "request-a".into());
        assert!(lease.bind_instance(&original));
        assert!(!lease.matches_instance(&replacement));
        let owned = lease.bound_instance::<Mutex<Option<OwnedFd>>>().unwrap();
        drop(owned.lock().unwrap().take());
        assert_closed(&mut old_observer);
        assert_open(&mut new_observer);
        assert!(leases.finish_if_current(&lease));
        assert_open(&mut new_observer);
    }

    #[test]
    fn stop_requires_both_identifiers_and_retains_the_cancelled_owner_until_cleanup() {
        let leases = AndroidTunLeases::new();
        let lease = leases.begin(instance(1), "request-a".into());
        assert!(leases.cancel_matching(instance(2), "request-a").is_none());
        assert!(leases.cancel_matching(instance(1), "request-b").is_none());
        assert!(!lease.is_cancelled());
        let cancelled = leases.cancel_matching(instance(1), "request-a").unwrap();
        assert!(Arc::ptr_eq(&cancelled, &lease));
        assert!(lease.is_cancelled());
        assert!(leases.is_current(&lease));
        assert!(leases.finish_if_current(&lease));
        assert!(!leases.finish_if_current(&lease));
        assert!(!leases.is_current(&lease));
    }

    #[test]
    fn repeated_text_identifiers_do_not_make_an_old_lease_current_again() {
        let leases = AndroidTunLeases::new();
        let old = leases.begin(instance(1), "same-request".into());
        let next = leases.begin(instance(1), "same-request".into());
        assert!(!leases.is_current(&old));
        assert!(leases.is_current(&next));
        assert!(!leases.finish_if_current(&old));
    }

    #[tokio::test]
    async fn cancellation_before_subscription_is_observed_without_an_event_listener() {
        let leases = AndroidTunLeases::new();
        let lease = leases.begin(instance(1), "request-a".into());
        leases.cancel_matching(instance(1), "request-a").unwrap();
        tokio::time::timeout(Duration::from_secs(1), lease.cancelled())
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn stopping_a_pending_install_releases_its_fake_descriptor_instead_of_committing() {
        let leases = AndroidTunLeases::new();
        let lease = leases.begin(instance(1), "request-a".into());
        let (owned, mut observer) = resource();
        let entered = Arc::new(tokio::sync::Notify::new());
        let entered_by_install = entered.clone();
        let installing = lease.clone();
        let pending = tokio::spawn(async move {
            let _owned = owned;
            entered_by_install.notify_one();
            tokio::select! {
                biased;
                _ = installing.cancelled() => false,
                _ = std::future::pending::<()>() => true,
            }
        });
        entered.notified().await;
        assert_open(&mut observer);
        leases.cancel_matching(instance(1), "request-a").unwrap();
        assert!(
            !tokio::time::timeout(Duration::from_secs(1), pending)
                .await
                .unwrap()
                .unwrap()
        );
        assert_closed(&mut observer);
        assert!(leases.finish_if_current(&lease));
    }

    #[test]
    fn dropping_an_unpolled_install_releases_its_owned_descriptor() {
        let (owned, mut observer) = resource();
        let pending = async move {
            let _owned = owned;
            std::future::pending::<()>().await;
        };
        assert_open(&mut observer);
        drop(pending);
        assert_closed(&mut observer);
    }

    #[test]
    fn late_cleanup_keeps_a_new_bindings_descriptor_alive() {
        let leases = AndroidTunLeases::new();
        let old = leases.begin(instance(1), "request-a".into());
        let next = leases.begin(instance(1), "request-b".into());
        let (owned, mut observer) = resource();
        let mut installed = Some(owned);
        if leases.finish_if_current(&old) {
            installed.take();
        }
        assert_open(&mut observer);
        assert!(leases.finish_if_current(&next));
        installed.take();
        assert_closed(&mut observer);
    }
    #[test]
    fn shared_members_survive_primary_drop_and_never_match_a_replacement_object() {
        let leases = AndroidTunLeases::new();
        let lease = leases.begin(instance(1), "shared-request".into());
        let primary = Arc::new(String::from("primary"));
        let secondary = Arc::new(String::from("secondary"));
        assert!(lease.bind_instance(&primary));
        lease.bind_member(&primary);
        lease.bind_member(&secondary);
        assert_eq!(lease.bound_members::<String>().len(), 2);
        drop(primary);
        let members = lease.bound_members::<String>();
        assert_eq!(members.len(), 1);
        assert!(Arc::ptr_eq(&members[0], &secondary));
        let replacement = Arc::new(String::from("secondary"));
        assert!(!Arc::ptr_eq(&members[0], &replacement));
        assert!(lease.bound_instance::<String>().is_none());
    }

    #[test]
    fn replace_in_place_preserves_members_without_cancelling_previous_lease() {
        let leases = AndroidTunLeases::new();
        let initial = leases.begin(instance(1), "req-initial".into());
        let proxy = Arc::new(String::from("proxy"));
        let mesh = Arc::new(String::from("mesh"));
        assert!(initial.bind_instance(&proxy));
        initial.bind_member(&proxy);

        let promoted = leases
            .replace_in_place(
                Some(&initial),
                instance(1),
                "req-reconf".into(),
                &proxy,
                &[proxy.clone(), mesh.clone()],
            )
            .expect("in-place promote should succeed");

        assert!(!initial.is_cancelled());
        assert!(!promoted.is_cancelled());
        assert!(leases.is_current(&promoted));
        assert_eq!(promoted.request_id, "req-reconf");
        assert!(promoted.matches_instance(&proxy));
        let bound = promoted.bound_members::<String>();
        assert_eq!(bound.len(), 2);
        assert!(bound.iter().any(|m| Arc::ptr_eq(m, &proxy)));
        assert!(bound.iter().any(|m| Arc::ptr_eq(m, &mesh)));
    }

    #[test]
    fn replace_in_place_rejects_when_previous_lease_was_cancelled() {
        let leases = AndroidTunLeases::new();
        let initial = leases.begin(instance(1), "req-initial".into());
        let proxy = Arc::new(String::from("proxy"));
        assert!(initial.bind_instance(&proxy));
        leases
            .cancel_matching(instance(1), "req-initial")
            .expect("cancel should match");

        let res = leases.replace_in_place(
            Some(&initial),
            instance(1),
            "req-reconf".into(),
            &proxy,
            std::slice::from_ref(&proxy),
        );
        assert!(res.is_err());
        assert!(leases.is_current(&initial));
    }

    #[test]
    fn bind_member_deduplicates_and_retain_members_restores_previous_set() {
        let leases = AndroidTunLeases::new();
        let lease = leases.begin(instance(1), "req-1".into());
        let proxy = Arc::new(String::from("proxy"));
        let mesh = Arc::new(String::from("mesh"));
        lease.bind_member(&proxy);
        lease.bind_member(&proxy);
        lease.bind_member(&mesh);
        assert_eq!(lease.bound_members::<String>().len(), 2);

        lease.retain_members(std::slice::from_ref(&proxy));
        let remaining = lease.bound_members::<String>();
        assert_eq!(remaining.len(), 1);
        assert!(Arc::ptr_eq(&remaining[0], &proxy));
    }

    #[test]
    fn cancel_matching_request_id_and_cancel_current_cover_reconfigure_revocation_window() {
        let leases = AndroidTunLeases::new();
        let initial = leases.begin(instance(1), "req-old".into());
        let proxy = Arc::new(String::from("proxy"));
        assert!(initial.bind_instance(&proxy));

        let promoted = leases
            .replace_in_place(
                Some(&initial),
                instance(2),
                "req-pending".into(),
                &proxy,
                std::slice::from_ref(&proxy),
            )
            .expect("promote should succeed");

        assert!(leases.cancel_matching(instance(1), "req-old").is_none());
        let cancelled = leases
            .cancel_matching_request_id("req-pending")
            .expect("pending request id should match promoted lease");
        assert!(Arc::ptr_eq(&cancelled, &promoted));
        assert!(promoted.is_cancelled());

        let next = leases.begin(instance(3), "req-next".into());
        let revoked = leases
            .cancel_current()
            .expect("current lease should cancel");
        assert!(Arc::ptr_eq(&revoked, &next));
        assert!(next.is_cancelled());
    }
}
