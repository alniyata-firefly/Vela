//! Canonical process-level ownership and lifecycle for EasyTier instances.

use std::{
    collections::{HashMap, hash_map::Entry},
    error::Error,
    fmt,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

use dashmap::DashMap;
use uuid::Uuid;

use crate::config::toml::{ConfigLoader as _, TomlConfig};
use crate::instance::{CoreInstance, CoreInstanceHost, CoreInstanceState};
use crate::process_runtime::CoreProcessRuntime;
#[cfg(feature = "web-client")]
use crate::{config::toml::ConfigSource, management::network_instance_running_info};
#[cfg(feature = "web-client")]
use vela_proto::api::manage::NetworkInstanceRunningInfo;

/// Runtime owner of a managed instance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InstanceOwner {
    MeshNetwork,
    DeviceProxy,
}

/// Stable identity required by the instance collection.
pub trait ManagedInstance: Send + Sync + 'static {
    fn instance_id(&self) -> Uuid;
}

impl<H> ManagedInstance for CoreInstance<H>
where
    H: CoreInstanceHost,
{
    fn instance_id(&self) -> Uuid {
        self.instance_id()
    }
}

/// Host-specific construction seam for one complete instance record.
pub trait InstanceFactory: Send + Sync + 'static {
    type Instance: ManagedInstance;
    type CreateContext;
    type Error;

    fn create(
        &self,
        config: TomlConfig,
        context: Self::CreateContext,
    ) -> Result<Arc<Self::Instance>, Self::Error>;

    /// Host inventory is deliberately independent of an Instance's configured
    /// uplink allowlist. Hosts without this capability report unsupported.
    fn network_interfaces(
        &self,
        _namespace: Option<String>,
    ) -> futures::future::BoxFuture<
        'static,
        anyhow::Result<crate::host_inventory::NetworkInterfaceInventory>,
    > {
        Box::pin(async { Ok(crate::host_inventory::NetworkInterfaceInventory::default()) })
    }

    /// Whether this Host understands manual uplink configuration, including
    /// Hosts which intentionally retain but do not apply it (for example Android).
    fn supports_manual_uplink_config(&self) -> bool {
        false
    }
}

/// Error returned while constructing or registering an instance.
#[derive(Debug)]
pub enum InstanceCreateError<E> {
    Factory(E),
    AlreadyExists { instance_id: Uuid },
}

impl<E> fmt::Display for InstanceCreateError<E>
where
    E: fmt::Display,
{
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Factory(error) => write!(formatter, "failed to create instance: {error:#}"),
            Self::AlreadyExists { instance_id } => {
                write!(formatter, "instance {instance_id} already exists")
            }
        }
    }
}

impl<E> Error for InstanceCreateError<E> where E: fmt::Debug + fmt::Display {}

/// Supplies the process runtime used by every instance created by this
/// factory.
pub trait ProcessRuntimeProvider: InstanceFactory {
    fn process_runtime(&self) -> Arc<CoreProcessRuntime>;
}

#[derive(Clone, Copy, Default)]
pub struct ConfigFilePermission(u8);

impl ConfigFilePermission {
    pub const READ_ONLY: u8 = 1 << 0;
    pub const NO_DELETE: u8 = 1 << 1;

    pub fn with_flag(self, flag: u8) -> Self {
        Self(self.0 | flag)
    }

    pub fn remove_flag(self, flag: u8) -> Self {
        Self(self.0 & !flag)
    }

    pub fn has_flag(&self, flag: u8) -> bool {
        self.0 & flag != 0
    }
}

impl From<u8> for ConfigFilePermission {
    fn from(value: u8) -> Self {
        Self(value)
    }
}

impl From<u32> for ConfigFilePermission {
    fn from(value: u32) -> Self {
        Self(value as u8)
    }
}

impl From<ConfigFilePermission> for u8 {
    fn from(value: ConfigFilePermission) -> Self {
        value.0
    }
}

impl From<ConfigFilePermission> for u32 {
    fn from(value: ConfigFilePermission) -> Self {
        value.0 as u32
    }
}

impl fmt::Debug for ConfigFilePermission {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let access = if self.has_flag(Self::READ_ONLY) {
            "READ_ONLY"
        } else {
            "EDITABLE"
        };
        let deletion = if self.has_flag(Self::NO_DELETE) {
            "NO_DELETE"
        } else {
            "DELETABLE"
        };
        write!(formatter, "{access}|{deletion}")
    }
}

#[derive(Debug, Clone)]
pub struct ConfigFileControl {
    pub path: Option<PathBuf>,
    pub permission: ConfigFilePermission,
}

impl ConfigFileControl {
    pub const STATIC_CONFIG: Self = Self {
        path: None,
        permission: ConfigFilePermission(
            ConfigFilePermission::READ_ONLY | ConfigFilePermission::NO_DELETE,
        ),
    };

    pub fn new(path: Option<PathBuf>, permission: ConfigFilePermission) -> Self {
        Self { path, permission }
    }

    pub fn is_read_only(&self) -> bool {
        self.permission.has_flag(ConfigFilePermission::READ_ONLY)
    }

    pub fn set_read_only(&mut self, read_only: bool) {
        self.permission = if read_only {
            self.permission.with_flag(ConfigFilePermission::READ_ONLY)
        } else {
            self.permission.remove_flag(ConfigFilePermission::READ_ONLY)
        };
    }

    pub fn is_no_delete(&self) -> bool {
        self.permission.has_flag(ConfigFilePermission::NO_DELETE)
    }

    pub fn set_no_delete(&mut self, no_delete: bool) {
        self.permission = if no_delete {
            self.permission.with_flag(ConfigFilePermission::NO_DELETE)
        } else {
            self.permission.remove_flag(ConfigFilePermission::NO_DELETE)
        };
    }

    pub fn is_deletable(&self) -> bool {
        !self.is_no_delete()
    }
}

pub struct DaemonGuard {
    guard: Option<Arc<()>>,
    notifier: Arc<tokio::sync::Notify>,
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        drop(self.guard.take());
        self.notifier.notify_one();
    }
}

struct ActiveStopGuard {
    active_stops: Arc<AtomicUsize>,
    notifier: Arc<tokio::sync::Notify>,
}

#[derive(Default)]
struct InstanceStateChanges {
    generation: AtomicUsize,
    notify: tokio::sync::Notify,
}

impl InstanceStateChanges {
    fn generation(&self) -> usize {
        self.generation.load(Ordering::Acquire)
    }

    fn mark_changed(&self) {
        self.generation.fetch_add(1, Ordering::AcqRel);
        self.notify.notify_waiters();
    }

    async fn wait_for_change(&self, generation: usize) -> usize {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            // Register the waiter before reading the generation: notify_waiters
            // does not retain permits, so a change landing between the read
            // and the await would otherwise be missed until the next change.
            notified.as_mut().enable();
            let current = self.generation();
            if current != generation {
                return current;
            }
            notified.await;
        }
    }
}

impl Drop for ActiveStopGuard {
    fn drop(&mut self) {
        let previous = self.active_stops.fetch_sub(1, Ordering::AcqRel);
        debug_assert!(previous > 0);
        self.notifier.notify_one();
    }
}

/// Owns all process-level Instance state and operations.
pub struct InstanceManager<F: InstanceFactory> {
    factory: F,
    instances: Mutex<HashMap<Uuid, Arc<F::Instance>>>,
    instance_owners: DashMap<Uuid, InstanceOwner>,
    config_controls: DashMap<Uuid, ConfigFileControl>,
    #[cfg(feature = "web-client")]
    retained_config_controls: DashMap<Uuid, ConfigFileControl>,
    #[cfg(feature = "web-client")]
    explicitly_stopped_instances: DashMap<Uuid, ()>,
    #[cfg(feature = "web-client")]
    pending_config_saves: DashMap<Uuid, ()>,
    notifier: Arc<tokio::sync::Notify>,
    config_dir: Option<PathBuf>,
    daemon_guard: Arc<()>,
    mutation_lock: Arc<tokio::sync::Mutex<()>>,
    runtime_handle: Option<tokio::runtime::Handle>,
    active_stops: Arc<AtomicUsize>,
    instance_state_changes: Arc<InstanceStateChanges>,
}

impl<F: InstanceFactory> InstanceManager<F> {
    pub fn supports_manual_uplink_config(&self) -> bool {
        self.factory.supports_manual_uplink_config()
    }

    pub async fn network_interfaces(
        &self,
        namespace: Option<String>,
    ) -> anyhow::Result<crate::host_inventory::NetworkInterfaceInventory> {
        self.factory.network_interfaces(namespace).await
    }

    pub fn new(factory: F, runtime_handle: Option<tokio::runtime::Handle>) -> Self {
        Self {
            factory,
            instances: Mutex::new(HashMap::new()),
            instance_owners: DashMap::new(),
            config_controls: DashMap::new(),
            #[cfg(feature = "web-client")]
            retained_config_controls: DashMap::new(),
            #[cfg(feature = "web-client")]
            explicitly_stopped_instances: DashMap::new(),
            #[cfg(feature = "web-client")]
            pending_config_saves: DashMap::new(),
            notifier: Arc::new(tokio::sync::Notify::new()),
            config_dir: None,
            daemon_guard: Arc::new(()),
            mutation_lock: Arc::new(tokio::sync::Mutex::new(())),
            runtime_handle,
            active_stops: Arc::new(AtomicUsize::new(0)),
            instance_state_changes: Arc::new(InstanceStateChanges::default()),
        }
    }

    pub fn with_config_path(mut self, config_dir: Option<PathBuf>) -> Self {
        self.config_dir = config_dir;
        self
    }

    pub fn create(
        &self,
        config: TomlConfig,
        context: F::CreateContext,
    ) -> Result<Arc<F::Instance>, InstanceCreateError<F::Error>> {
        let instance = self
            .factory
            .create(config, context)
            .map_err(InstanceCreateError::Factory)?;
        let instance_id = instance.instance_id();
        let mut instances = self.instances.lock().expect("instance map lock poisoned");

        match instances.entry(instance_id) {
            Entry::Vacant(entry) => {
                entry.insert(instance.clone());
                Ok(instance)
            }
            Entry::Occupied(_) => Err(InstanceCreateError::AlreadyExists { instance_id }),
        }
    }

    pub(crate) fn get(&self, instance_id: Uuid) -> Option<Arc<F::Instance>> {
        self.instances
            .lock()
            .expect("instance map lock poisoned")
            .get(&instance_id)
            .cloned()
    }

    pub(crate) fn list(&self) -> Vec<Arc<F::Instance>> {
        self.instances
            .lock()
            .expect("instance map lock poisoned")
            .values()
            .cloned()
            .collect()
    }

    pub(crate) fn remove(&self, instance_id: Uuid) -> Option<Arc<F::Instance>> {
        self.instances
            .lock()
            .expect("instance map lock poisoned")
            .remove(&instance_id)
    }

    pub fn instance_owner(&self, id: Uuid) -> Option<InstanceOwner> {
        self.instance_owners.get(&id).map(|owner| *owner)
    }

    pub fn config_control(&self, instance_id: Uuid) -> Option<ConfigFileControl> {
        self.config_controls
            .get(&instance_id)
            .map(|control| control.clone())
    }

    pub fn mutation_lock(&self) -> Arc<tokio::sync::Mutex<()>> {
        self.mutation_lock.clone()
    }

    /// Call while holding mutation_lock, after durable save or full apply.
    #[cfg(feature = "web-client")]
    pub(crate) fn set_config_save_pending(&self, instance_id: Uuid, pending: bool) {
        if pending {
            self.pending_config_saves.insert(instance_id, ());
        } else {
            self.pending_config_saves.remove(&instance_id);
        }
    }

    #[cfg(feature = "web-client")]
    pub(crate) fn has_pending_config_save(&self, instance_id: Uuid) -> bool {
        self.pending_config_saves.contains_key(&instance_id)
    }

    #[cfg(feature = "web-client")]
    pub(crate) fn retained_config_control(&self, instance_id: Uuid) -> Option<ConfigFileControl> {
        self.retained_config_controls
            .get(&instance_id)
            .map(|value| value.clone())
    }

    #[cfg(feature = "web-client")]
    pub(crate) fn retain_config_control(&self, instance_id: Uuid, control: ConfigFileControl) {
        if control.path.is_some() {
            self.retained_config_controls.insert(instance_id, control);
        }
    }

    #[cfg(feature = "web-client")]
    pub(crate) fn forget_config_control(&self, instance_id: Uuid) {
        self.retained_config_controls.remove(&instance_id);
        self.pending_config_saves.remove(&instance_id);
    }

    #[cfg(feature = "web-client")]
    pub(crate) fn retain_stopped_instance(&self, instance_id: Uuid) {
        self.explicitly_stopped_instances.insert(instance_id, ());
    }

    #[cfg(feature = "web-client")]
    pub(crate) fn is_explicitly_stopped(&self, instance_id: Uuid) -> bool {
        self.explicitly_stopped_instances.contains_key(&instance_id)
    }

    #[cfg(feature = "web-client")]
    pub(crate) fn release_stopped_instance(&self, instance_id: Uuid) {
        if self
            .explicitly_stopped_instances
            .remove(&instance_id)
            .is_some()
        {
            self.notifier.notify_one();
        }
    }

    #[cfg(feature = "web-client")]
    pub(crate) fn configured_instance_ids(&self) -> Vec<Uuid> {
        self.config_controls
            .iter()
            .chain(self.retained_config_controls.iter())
            .filter(|control| control.path.is_some())
            .map(|control| *control.key())
            .collect::<std::collections::HashSet<_>>()
            .into_iter()
            .collect()
    }

    pub fn config_dir(&self) -> Option<&PathBuf> {
        self.config_dir.as_ref()
    }

    pub fn register_daemon(&self) -> DaemonGuard {
        DaemonGuard {
            guard: Some(self.daemon_guard.clone()),
            notifier: self.notifier.clone(),
        }
    }

    pub fn notify_runtime_control_changed(&self) {
        self.instance_state_changes.mark_changed();
    }

    pub(crate) fn instance_state_generation(&self) -> usize {
        self.instance_state_changes.generation()
    }

    pub(crate) async fn wait_for_instance_state_change(&self, generation: usize) -> usize {
        self.instance_state_changes
            .wait_for_change(generation)
            .await
    }
}

impl<F: ProcessRuntimeProvider> InstanceManager<F> {
    pub fn process_runtime(&self) -> Arc<CoreProcessRuntime> {
        self.factory.process_runtime()
    }
}

impl<F, H> InstanceManager<F>
where
    F: InstanceFactory<Instance = CoreInstance<H>, CreateContext = ()>,
    F::Error: fmt::Debug + fmt::Display + Send + Sync + 'static,
    H: CoreInstanceHost,
{
    fn resolve_runtime(&self, action: &str) -> anyhow::Result<tokio::runtime::Handle> {
        self.runtime_handle
            .clone()
            .or_else(|| tokio::runtime::Handle::try_current().ok())
            .ok_or_else(|| anyhow::anyhow!("tokio runtime not found, cannot {action} instance"))
    }

    fn create_with_owner(
        &self,
        config: TomlConfig,
        owner: InstanceOwner,
    ) -> anyhow::Result<Arc<CoreInstance<H>>> {
        let requested_id = config.get_id();
        match (owner, self.instance_owner(requested_id)) {
            (InstanceOwner::MeshNetwork, Some(InstanceOwner::DeviceProxy)) => {
                anyhow::bail!("cannot overwrite device proxy instance {requested_id} via mesh API");
            }
            (InstanceOwner::DeviceProxy, Some(InstanceOwner::MeshNetwork)) => {
                anyhow::bail!(
                    "cannot overwrite mesh network instance {requested_id} via device proxy API"
                );
            }
            _ => {}
        }

        let instance = self
            .factory
            .create(config, ())
            .map_err(InstanceCreateError::Factory)
            .map_err(anyhow::Error::new)?;
        let instance_id = instance.instance_id();
        let mut instances = self.instances.lock().expect("instance map lock poisoned");

        match instances.entry(instance_id) {
            Entry::Vacant(entry) => {
                entry.insert(instance.clone());
                self.instance_owners.insert(instance_id, owner);
                Ok(instance)
            }
            Entry::Occupied(_) => match (owner, self.instance_owner(instance_id)) {
                (InstanceOwner::MeshNetwork, Some(InstanceOwner::DeviceProxy)) => {
                    anyhow::bail!(
                        "cannot overwrite device proxy instance {instance_id} via mesh API"
                    );
                }
                (InstanceOwner::DeviceProxy, Some(InstanceOwner::MeshNetwork)) => {
                    anyhow::bail!(
                        "cannot overwrite mesh network instance {instance_id} via device proxy API"
                    );
                }
                _ => Err(anyhow::Error::new(
                    InstanceCreateError::<F::Error>::AlreadyExists { instance_id },
                )),
            },
        }
    }

    pub fn run_network_instance(
        &self,
        config: TomlConfig,
        control: ConfigFileControl,
    ) -> anyhow::Result<Uuid> {
        let runtime = self.resolve_runtime("start")?;
        let instance = self.create_with_owner(config, InstanceOwner::MeshNetwork)?;
        let instance_id = instance.instance_id();
        self.config_controls.insert(instance_id, control);
        #[cfg(feature = "web-client")]
        self.release_stopped_instance(instance_id);
        let notifier = self.notifier.clone();
        let instance_state_changes = self.instance_state_changes.clone();
        runtime.spawn(async move {
            if let Err(error) = instance.start().await {
                tracing::error!(
                    error = %format_args!("{error:#}"),
                    %instance_id,
                    "instance failed to start"
                );
            }
            instance_state_changes.mark_changed();
            notifier.notify_one();
        });
        Ok(instance_id)
    }

    pub async fn run_device_proxy_instance_and_wait(
        &self,
        config: TomlConfig,
        control: ConfigFileControl,
        readiness_rx: Option<tokio::sync::oneshot::Receiver<Result<(), String>>>,
        timeout: std::time::Duration,
    ) -> anyhow::Result<Uuid> {
        let runtime = self.resolve_runtime("start")?;
        let instance = self.create_with_owner(config, InstanceOwner::DeviceProxy)?;
        let instance_id = instance.instance_id();
        self.config_controls.insert(instance_id, control);
        #[cfg(feature = "web-client")]
        self.release_stopped_instance(instance_id);

        let deadline = crate::foundation::time::Instant::now() + timeout;
        let start_instance = instance.clone();
        let start_task = tokio_util::task::AbortOnDropHandle::new(
            runtime.spawn(async move { start_instance.start().await }),
        );
        let start_result = match crate::foundation::time::timeout(timeout, start_task).await {
            Ok(Ok(Ok(()))) => Ok(()),
            Ok(Ok(Err(error))) => Err(error),
            Ok(Err(join_error)) => Err(anyhow::anyhow!(
                "device proxy instance {instance_id} start task failed: {join_error}"
            )),
            Err(_) => Err(anyhow::anyhow!(
                "device proxy instance {instance_id} start timed out after {timeout:?}"
            )),
        };

        let ready_result = match start_result {
            Ok(()) => match readiness_rx {
                None => Ok(()),
                Some(mut rx) => match rx.try_recv() {
                    Ok(Ok(())) => Ok(()),
                    Ok(Err(reason)) => Err(anyhow::anyhow!(
                        "device proxy instance {instance_id} readiness failed: {reason}"
                    )),
                    Err(tokio::sync::oneshot::error::TryRecvError::Closed) => Err(anyhow::anyhow!(
                        "device proxy instance {instance_id} readiness channel closed before reporting ready"
                    )),
                    Err(tokio::sync::oneshot::error::TryRecvError::Empty) => {
                        let remaining = deadline
                            .saturating_duration_since(crate::foundation::time::Instant::now());
                        match crate::foundation::time::timeout(remaining, rx).await {
                            Ok(Ok(Ok(()))) => Ok(()),
                            Ok(Ok(Err(reason))) => Err(anyhow::anyhow!(
                                "device proxy instance {instance_id} readiness failed: {reason}"
                            )),
                            Ok(Err(_)) => Err(anyhow::anyhow!(
                                "device proxy instance {instance_id} readiness channel closed before reporting ready"
                            )),
                            Err(_) => Err(anyhow::anyhow!(
                                "device proxy instance {instance_id} readiness timed out after {timeout:?}"
                            )),
                        }
                    }
                },
            },
            Err(error) => Err(error),
        };

        if let Err(error) = ready_result {
            self.active_stops.fetch_add(1, Ordering::AcqRel);
            let active_stop = ActiveStopGuard {
                active_stops: self.active_stops.clone(),
                notifier: self.notifier.clone(),
            };
            self.config_controls.remove(&instance_id);
            self.instance_owners.remove(&instance_id);
            let removed = self.remove(instance_id).unwrap_or(instance);
            self.instance_state_changes.mark_changed();
            if let Err(stop_error) = runtime
                .spawn(async move {
                    let _active_stop = active_stop;
                    removed.stop().await;
                })
                .await
            {
                tracing::warn!(
                    error = %stop_error,
                    %instance_id,
                    "device proxy instance cleanup stop task failed"
                );
            }
            self.notifier.notify_one();
            return Err(error);
        }

        self.instance_state_changes.mark_changed();
        self.notifier.notify_one();
        Ok(instance_id)
    }

    pub async fn stop_device_proxy_instance(&self, instance_id: Uuid) -> anyhow::Result<()> {
        let runtime = self.resolve_runtime("stop")?;
        match self.instance_owner(instance_id) {
            Some(InstanceOwner::MeshNetwork) => {
                anyhow::bail!(
                    "cannot stop mesh network instance {instance_id} via device proxy API"
                );
            }
            None if self.get(instance_id).is_some() => {
                anyhow::bail!("instance {instance_id} is not owned by device proxy");
            }
            _ => {}
        }

        self.active_stops.fetch_add(1, Ordering::AcqRel);
        let active_stop = ActiveStopGuard {
            active_stops: self.active_stops.clone(),
            notifier: self.notifier.clone(),
        };
        self.config_controls.remove(&instance_id);
        self.instance_owners.remove(&instance_id);
        let Some(instance) = self.remove(instance_id) else {
            drop(active_stop);
            return Ok(());
        };
        self.instance_state_changes.mark_changed();

        runtime
            .spawn(async move {
                let _active_stop = active_stop;
                instance.stop().await;
            })
            .await
            .map_err(|error| anyhow::anyhow!("device proxy instance stop task failed: {error}"))?;
        Ok(())
    }

    pub async fn shutdown_all_instances(&self) -> anyhow::Result<()> {
        let runtime = self.resolve_runtime("stop")?;
        self.active_stops.fetch_add(1, Ordering::AcqRel);
        let active_stop = ActiveStopGuard {
            active_stops: self.active_stops.clone(),
            notifier: self.notifier.clone(),
        };
        let removed = {
            let mut instances = self.instances.lock().expect("instance map lock poisoned");
            instances
                .drain()
                .map(|(_, instance)| instance)
                .collect::<Vec<_>>()
        };
        self.config_controls.clear();
        self.instance_owners.clear();
        #[cfg(feature = "web-client")]
        {
            self.explicitly_stopped_instances.clear();
            self.notifier.notify_waiters();
        }
        if removed.is_empty() {
            drop(active_stop);
            return Ok(());
        }
        self.instance_state_changes.mark_changed();

        runtime
            .spawn(async move {
                let _active_stop = active_stop;
                for instance in removed {
                    instance.stop().await;
                }
            })
            .await
            .map_err(|error| anyhow::anyhow!("shutdown all instances stop task failed: {error}"))?;
        Ok(())
    }

    pub async fn delete_network_instances(
        &self,
        instance_ids: impl IntoIterator<Item = Uuid>,
    ) -> anyhow::Result<Vec<Uuid>> {
        let runtime = self.resolve_runtime("stop")?;
        self.active_stops.fetch_add(1, Ordering::AcqRel);
        let active_stop = ActiveStopGuard {
            active_stops: self.active_stops.clone(),
            notifier: self.notifier.clone(),
        };
        let mut removed = Vec::new();
        for instance_id in instance_ids {
            if self.instance_owner(instance_id) == Some(InstanceOwner::DeviceProxy) {
                tracing::debug!(
                    %instance_id,
                    "skipping device proxy instance in delete_network_instances"
                );
                continue;
            }
            self.config_controls.remove(&instance_id);
            self.instance_owners.remove(&instance_id);
            if let Some(instance) = self.remove(instance_id) {
                removed.push(instance);
            }
        }
        if removed.is_empty() {
            drop(active_stop);
            return Ok(self.instance_ids());
        }
        self.instance_state_changes.mark_changed();

        runtime
            .spawn(async move {
                let _active_stop = active_stop;
                for instance in removed {
                    instance.stop().await;
                }
            })
            .await
            .map_err(|error| anyhow::anyhow!("instance stop task failed: {error}"))?;
        Ok(self.instance_ids())
    }

    pub async fn retain_network_instances(&self, retained: &[Uuid]) -> anyhow::Result<Vec<Uuid>> {
        let removed = self
            .list()
            .into_iter()
            .map(|instance| instance.instance_id())
            .filter(|instance_id| {
                !retained.contains(instance_id)
                    && self.instance_owner(*instance_id) != Some(InstanceOwner::DeviceProxy)
            })
            .collect::<Vec<_>>();
        self.delete_network_instances(removed).await
    }

    pub fn instance_ids(&self) -> Vec<Uuid> {
        self.list()
            .into_iter()
            .map(|instance| instance.instance_id())
            .collect()
    }

    pub fn failed_instance_ids(&self) -> Vec<Uuid> {
        self.list()
            .into_iter()
            .filter(|instance| {
                instance.state() == CoreInstanceState::Stopped
                    && instance
                        .latest_error()
                        .is_some_and(|error| !error.trim().is_empty())
            })
            .map(|instance| instance.instance_id())
            .collect()
    }

    pub fn instance(&self, instance_id: Uuid) -> Option<Arc<CoreInstance<H>>> {
        self.get(instance_id)
    }

    pub fn instances(&self) -> Vec<Arc<CoreInstance<H>>> {
        self.list()
    }

    pub fn attach_tun_fd(&self, instance_id: Uuid, fd: i32) -> anyhow::Result<()> {
        self.get(instance_id)
            .ok_or_else(|| anyhow::anyhow!("instance {instance_id} not found"))?
            .attach_tun_fd(fd)
    }

    pub fn data_plane_runtime_handle(&self, instance_id: &Uuid) -> Option<tokio::runtime::Handle> {
        self.instance(*instance_id)?
            .runtime_handle()
            .or_else(|| self.runtime_handle.clone())
            .or_else(|| tokio::runtime::Handle::try_current().ok())
    }

    pub async fn wait(&self) {
        loop {
            let instance_running = self
                .list()
                .iter()
                .any(|instance| instance.state() != crate::instance::CoreInstanceState::Stopped);
            let daemon_running = Arc::strong_count(&self.daemon_guard) > 1;
            let instance_stopping = self.active_stops.load(Ordering::Acquire) != 0;
            // A user-requested remote stop retains its management endpoint,
            // including a non-daemon CLI. Natural exit/failure never sets it.
            #[cfg(feature = "web-client")]
            let explicit_stop_retained = !self.explicitly_stopped_instances.is_empty();
            #[cfg(not(feature = "web-client"))]
            let explicit_stop_retained = false;
            if !instance_running && !instance_stopping && !daemon_running && !explicit_stop_retained
            {
                return;
            }
            self.notifier.notified().await;
        }
    }

    #[cfg(feature = "web-client")]
    pub fn config(&self, instance_id: Uuid) -> Option<TomlConfig> {
        self.get(instance_id)
            .and_then(|instance| instance.toml_config())
    }

    #[cfg(feature = "web-client")]
    pub fn config_source(&self, instance_id: Uuid) -> Option<ConfigSource> {
        self.config(instance_id)
            .map(|config| config.get_network_config_source())
    }

    #[cfg(feature = "web-client")]
    pub async fn network_info(&self, instance_id: Uuid) -> Option<NetworkInstanceRunningInfo> {
        let instance = self.get(instance_id)?;
        network_instance_running_info(instance.as_ref()).await.ok()
    }

    #[cfg(feature = "web-client")]
    pub async fn collect_network_infos(
        &self,
    ) -> anyhow::Result<std::collections::BTreeMap<Uuid, NetworkInstanceRunningInfo>> {
        let mut result = std::collections::BTreeMap::new();
        for instance in self.list() {
            result.insert(
                instance.instance_id(),
                network_instance_running_info(instance.as_ref()).await?,
            );
        }
        Ok(result)
    }

    #[cfg(feature = "web-client")]
    pub fn collect_network_infos_sync(
        &self,
    ) -> anyhow::Result<std::collections::BTreeMap<Uuid, NetworkInstanceRunningInfo>> {
        self.runtime_handle
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("InstanceManager runtime handle is unavailable"))?
            .block_on(self.collect_network_infos())
    }

    #[cfg(feature = "proxy-smoltcp-stack")]
    pub fn data_plane_session(
        &self,
        instance_id: &Uuid,
    ) -> Option<Arc<crate::gateway::DataPlaneSession<H>>> {
        self.instance(*instance_id)
            .map(|instance| instance.data_plane_session())
    }

    #[cfg(feature = "proxy-smoltcp-stack")]
    pub async fn data_plane_tcp_connect(
        &self,
        instance_id: &Uuid,
        dst_addr: std::net::SocketAddr,
        timeout: std::time::Duration,
    ) -> anyhow::Result<crate::gateway::DataPlaneTcpStream> {
        Ok(self
            .instance(*instance_id)
            .ok_or_else(|| anyhow::anyhow!("instance {instance_id} not found"))?
            .data_plane_tcp_connect(dst_addr, timeout)
            .await?)
    }

    #[cfg(feature = "proxy-smoltcp-stack")]
    pub async fn data_plane_tcp_bind(
        &self,
        instance_id: &Uuid,
        local_port: u16,
        timeout: std::time::Duration,
    ) -> anyhow::Result<crate::gateway::DataPlaneTcpListener> {
        Ok(self
            .instance(*instance_id)
            .ok_or_else(|| anyhow::anyhow!("instance {instance_id} not found"))?
            .data_plane_tcp_bind(local_port, timeout)
            .await?)
    }

    #[cfg(feature = "proxy-smoltcp-stack")]
    pub async fn data_plane_udp_bind(
        &self,
        instance_id: &Uuid,
        local_port: u16,
        timeout: std::time::Duration,
    ) -> anyhow::Result<crate::gateway::DataPlaneUdpSocket> {
        Ok(self
            .instance(*instance_id)
            .ok_or_else(|| anyhow::anyhow!("instance {instance_id} not found"))?
            .data_plane_udp_bind(local_port, timeout)
            .await?)
    }
}

#[cfg(test)]
mod instance_state_change_tests {
    use super::InstanceStateChanges;
    use std::{sync::Arc, time::Duration};

    #[tokio::test]
    async fn state_change_wait_observes_existing_and_future_changes() {
        let changes = Arc::new(InstanceStateChanges::default());

        let observed = changes.generation();
        changes.mark_changed();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), changes.wait_for_change(observed))
                .await
                .expect("an existing change must not be lost"),
            1
        );

        let observed = changes.generation();
        let waiter_changes = changes.clone();
        let waiter = tokio::spawn(async move { waiter_changes.wait_for_change(observed).await });
        tokio::task::yield_now().await;
        changes.mark_changed();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), waiter)
                .await
                .expect("a future change must wake the waiter")
                .unwrap(),
            2
        );
    }
}

#[cfg(test)]
mod tests {
    use std::{
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        thread,
    };

    use super::*;
    struct TestFactory {
        drops: Arc<AtomicUsize>,
    }

    #[derive(Debug)]
    struct TestInstance {
        id: Uuid,
        drops: Arc<AtomicUsize>,
    }

    impl ManagedInstance for TestInstance {
        fn instance_id(&self) -> Uuid {
            self.id
        }
    }

    impl Drop for TestInstance {
        fn drop(&mut self) {
            self.drops.fetch_add(1, Ordering::SeqCst);
        }
    }

    impl InstanceFactory for TestFactory {
        type Instance = TestInstance;
        type CreateContext = ();
        type Error = std::convert::Infallible;

        fn create(
            &self,
            config: TomlConfig,
            (): Self::CreateContext,
        ) -> Result<Arc<Self::Instance>, Self::Error> {
            Ok(Arc::new(TestInstance {
                id: config.get_id(),
                drops: self.drops.clone(),
            }))
        }
    }

    fn manager() -> (Arc<InstanceManager<TestFactory>>, Arc<AtomicUsize>) {
        let drops = Arc::new(AtomicUsize::new(0));
        (
            Arc::new(InstanceManager::new(
                TestFactory {
                    drops: drops.clone(),
                },
                None,
            )),
            drops,
        )
    }

    fn config(instance_id: Uuid) -> TomlConfig {
        let config = TomlConfig::default();
        config.set_id(instance_id);
        config
    }

    #[tokio::test]
    async fn host_without_inventory_capability_explicitly_reports_unsupported() {
        let (manager, _) = manager();
        let inventory = manager.network_interfaces(None).await.unwrap();
        assert!(!inventory.supported);
        assert!(inventory.interfaces.is_empty());
        assert!(!manager.supports_manual_uplink_config());
    }

    #[test]
    fn duplicate_create_drops_losing_complete_record() {
        let (manager, drops) = manager();
        let instance_id = Uuid::new_v4();
        let first = manager.create(config(instance_id), ()).unwrap();
        let error = manager.create(config(instance_id), ()).unwrap_err();

        assert!(matches!(
            error,
            InstanceCreateError::AlreadyExists {
                instance_id: duplicate
            } if duplicate == instance_id
        ));
        assert_eq!(drops.load(Ordering::SeqCst), 1);
        assert!(Arc::ptr_eq(&first, &manager.get(instance_id).unwrap()));
    }

    #[test]
    fn concurrent_duplicate_create_registers_exactly_one_instance() {
        let (manager, drops) = manager();
        let instance_id = Uuid::new_v4();
        let workers = (0..2)
            .map(|_| {
                let manager = manager.clone();
                thread::spawn(move || manager.create(config(instance_id), ()))
            })
            .collect::<Vec<_>>();
        let results = workers
            .into_iter()
            .map(|worker| worker.join().unwrap())
            .collect::<Vec<_>>();

        assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
        assert_eq!(results.iter().filter(|result| result.is_err()).count(), 1);
        assert_eq!(drops.load(Ordering::SeqCst), 1);
        assert_eq!(manager.list().len(), 1);
    }

    #[test]
    fn list_is_an_arc_snapshot_and_remove_returns_exact_stored_value() {
        let (manager, drops) = manager();
        let first_id = Uuid::new_v4();
        let second_id = Uuid::new_v4();
        let first = manager.create(config(first_id), ()).unwrap();
        let second = manager.create(config(second_id), ()).unwrap();

        let snapshot = manager.list();
        let removed = manager.remove(first_id).unwrap();

        assert!(Arc::ptr_eq(&first, &removed));
        assert!(snapshot.iter().any(|item| Arc::ptr_eq(item, &removed)));
        assert!(manager.get(first_id).is_none());
        assert!(Arc::ptr_eq(&second, &manager.get(second_id).unwrap()));
        drop(removed);
        drop(first);
        assert_eq!(drops.load(Ordering::SeqCst), 0);
        drop(snapshot);
        assert_eq!(drops.load(Ordering::SeqCst), 1);
    }
}

#[cfg(test)]
mod device_proxy_owner_tests {
    use std::{
        sync::{
            Arc,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        },
        time::Duration,
    };

    use super::*;
    use crate::{
        gateway::dhcp::DhcpHost,
        host::testkit::{TestDns, TestHost},
        instance::{CoreHostAdapters, CoreInstanceState, CorePacketPlane, InstanceRuntimeHost},
    };

    struct ConfigurableRuntime {
        fail_prepare: Arc<AtomicBool>,
        shutdown_count: Arc<AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl InstanceRuntimeHost for ConfigurableRuntime {
        async fn prepare(
            &self,
            _packet_plane: Arc<CorePacketPlane>,
        ) -> anyhow::Result<Option<Arc<dyn DhcpHost>>> {
            if self.fail_prepare.load(Ordering::Acquire) {
                anyhow::bail!("injected prepare failure");
            }
            Ok(None)
        }

        async fn shutdown(&self) {
            self.shutdown_count.fetch_add(1, Ordering::AcqRel);
        }
    }

    struct CoreTestFactory {
        process_runtime: Arc<CoreProcessRuntime>,
        fail_prepare: Arc<AtomicBool>,
        shutdown_count: Arc<AtomicUsize>,
    }

    impl InstanceFactory for CoreTestFactory {
        type Instance = CoreInstance<TestHost>;
        type CreateContext = ();
        type Error = anyhow::Error;

        fn create(&self, config: TomlConfig, (): ()) -> anyhow::Result<Arc<Self::Instance>> {
            let (sink, _receiver) = tokio::sync::mpsc::channel(16);
            let mut adapters = CoreHostAdapters::new(
                Arc::new(TestHost::default()),
                Arc::new(TestDns),
                Arc::new(sink),
                self.process_runtime.clone(),
            );
            adapters.instance_runtime = Arc::new(ConfigurableRuntime {
                fail_prepare: self.fail_prepare.clone(),
                shutdown_count: self.shutdown_count.clone(),
            });
            CoreInstance::from_toml(config, adapters)
        }
    }

    fn core_manager() -> (
        Arc<InstanceManager<CoreTestFactory>>,
        Arc<AtomicBool>,
        Arc<AtomicUsize>,
    ) {
        let fail_prepare = Arc::new(AtomicBool::new(false));
        let shutdown_count = Arc::new(AtomicUsize::new(0));
        let manager = Arc::new(InstanceManager::new(
            CoreTestFactory {
                process_runtime: CoreProcessRuntime::new(),
                fail_prepare: fail_prepare.clone(),
                shutdown_count: shutdown_count.clone(),
            },
            None,
        ));
        (manager, fail_prepare, shutdown_count)
    }

    fn test_toml(id: Uuid, name: &str) -> TomlConfig {
        let config = TomlConfig::default();
        config.set_id(id);
        config.set_dhcp(false);
        config.set_hostname(Some(name.to_owned()));
        config.set_inst_name(format!("{name}-{id}"));
        config.set_listeners(Vec::new());
        let mut flags = config.get_flags();
        flags.no_tun = false;
        config.set_flags(flags);
        config
    }

    async fn wait_running(manager: &InstanceManager<CoreTestFactory>, id: Uuid) {
        let instance = manager.instance(id).expect("instance must exist");
        tokio::time::timeout(Duration::from_secs(3), async {
            while instance.state() != CoreInstanceState::Running {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("instance should reach Running state");
    }

    #[tokio::test]
    async fn mesh_delete_and_retain_cannot_remove_device_proxy_instance() {
        let (manager, _fail_prepare, shutdown_count) = core_manager();
        let mesh_id = Uuid::new_v4();
        let proxy_id = Uuid::new_v4();

        manager
            .run_network_instance(test_toml(mesh_id, "mesh"), ConfigFileControl::STATIC_CONFIG)
            .unwrap();
        wait_running(&manager, mesh_id).await;
        assert_eq!(
            manager.instance_owner(mesh_id),
            Some(InstanceOwner::MeshNetwork)
        );

        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        ready_tx.send(Ok(())).unwrap();
        let started_proxy_id = manager
            .run_device_proxy_instance_and_wait(
                test_toml(proxy_id, "proxy"),
                ConfigFileControl::STATIC_CONFIG,
                Some(ready_rx),
                Duration::from_secs(5),
            )
            .await
            .unwrap();
        assert_eq!(started_proxy_id, proxy_id);
        assert_eq!(
            manager.instance_owner(proxy_id),
            Some(InstanceOwner::DeviceProxy)
        );

        // Mesh API cannot overwrite the device proxy instance.
        let overwrite_err = manager
            .run_network_instance(
                test_toml(proxy_id, "mesh-override"),
                ConfigFileControl::STATIC_CONFIG,
            )
            .unwrap_err();
        assert!(overwrite_err.to_string().contains("device proxy"));

        // Device proxy API cannot overwrite a mesh network instance.
        let proxy_overwrite_err = manager
            .run_device_proxy_instance_and_wait(
                test_toml(mesh_id, "proxy-override"),
                ConfigFileControl::STATIC_CONFIG,
                None,
                Duration::from_secs(2),
            )
            .await
            .unwrap_err();
        assert!(proxy_overwrite_err.to_string().contains("mesh network"));

        // Explicit delete_network_instances must skip DeviceProxy.
        let remaining = manager.delete_network_instances([proxy_id]).await.unwrap();
        assert!(remaining.contains(&proxy_id));
        assert!(remaining.contains(&mesh_id));
        assert_eq!(
            manager.instance_owner(proxy_id),
            Some(InstanceOwner::DeviceProxy)
        );
        assert_eq!(shutdown_count.load(Ordering::Acquire), 0);

        // retain_network_instances(&[]) removes mesh instances but preserves DeviceProxy.
        let remaining = manager.retain_network_instances(&[]).await.unwrap();
        assert_eq!(remaining, vec![proxy_id]);
        assert!(manager.instance(mesh_id).is_none());
        assert!(manager.instance_owner(mesh_id).is_none());
        assert!(manager.instance(proxy_id).is_some());
        assert_eq!(
            manager.instance_owner(proxy_id),
            Some(InstanceOwner::DeviceProxy)
        );
        assert_eq!(shutdown_count.load(Ordering::Acquire), 1);

        // stop_device_proxy_instance removes it cleanly.
        manager.stop_device_proxy_instance(proxy_id).await.unwrap();
        assert!(manager.instance(proxy_id).is_none());
        assert!(manager.instance_owner(proxy_id).is_none());
        assert!(manager.config_control(proxy_id).is_none());
        assert_eq!(shutdown_count.load(Ordering::Acquire), 2);
    }

    #[tokio::test]
    async fn shutdown_all_instances_stops_both_mesh_and_device_proxy() {
        let (manager, _fail_prepare, shutdown_count) = core_manager();
        let mesh_id = Uuid::new_v4();
        let proxy_id = Uuid::new_v4();

        manager
            .run_network_instance(test_toml(mesh_id, "mesh"), ConfigFileControl::STATIC_CONFIG)
            .unwrap();
        wait_running(&manager, mesh_id).await;

        manager
            .run_device_proxy_instance_and_wait(
                test_toml(proxy_id, "proxy"),
                ConfigFileControl::STATIC_CONFIG,
                None,
                Duration::from_secs(5),
            )
            .await
            .unwrap();

        // stop_device_proxy_instance refuses to stop MeshNetwork.
        assert!(manager.stop_device_proxy_instance(mesh_id).await.is_err());
        assert!(manager.instance(mesh_id).is_some());

        manager.shutdown_all_instances().await.unwrap();
        assert!(manager.instance_ids().is_empty());
        assert!(manager.instance_owner(mesh_id).is_none());
        assert!(manager.instance_owner(proxy_id).is_none());
        assert_eq!(shutdown_count.load(Ordering::Acquire), 2);
    }

    #[cfg(feature = "web-client")]
    #[tokio::test]
    async fn shutdown_all_instances_clears_explicitly_stopped_instances_and_unblocks_wait() {
        let (manager, _fail_prepare, _shutdown_count) = core_manager();
        let stopped_id = Uuid::new_v4();
        manager.retain_stopped_instance(stopped_id);
        assert!(manager.is_explicitly_stopped(stopped_id));

        let wait_manager = manager.clone();
        let wait_task = tokio::spawn(async move {
            wait_manager.wait().await;
        });
        tokio::task::yield_now().await;
        assert!(!wait_task.is_finished());

        manager.shutdown_all_instances().await.unwrap();
        assert!(!manager.is_explicitly_stopped(stopped_id));
        tokio::time::timeout(Duration::from_secs(2), wait_task)
            .await
            .expect("manager.wait() must unblock after shutdown_all_instances")
            .unwrap();
    }

    #[tokio::test]
    async fn run_device_proxy_instance_and_wait_cleans_up_on_readiness_failure_and_timeout() {
        let (manager, fail_prepare, shutdown_count) = core_manager();
        let proxy_id = Uuid::new_v4();

        // Readiness channel error cleans up and stops the instance.
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        ready_tx.send(Err("tun bind failed".to_owned())).unwrap();
        let err = manager
            .run_device_proxy_instance_and_wait(
                test_toml(proxy_id, "proxy-fail"),
                ConfigFileControl::STATIC_CONFIG,
                Some(ready_rx),
                Duration::from_secs(5),
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("tun bind failed"));
        assert!(manager.instance(proxy_id).is_none());
        assert!(manager.instance_owner(proxy_id).is_none());
        assert!(manager.config_control(proxy_id).is_none());
        assert_eq!(shutdown_count.load(Ordering::Acquire), 1);

        // Readiness timeout cleans up and stops the instance.
        let (_held_tx, timeout_rx) = tokio::sync::oneshot::channel::<Result<(), String>>();
        let err = manager
            .run_device_proxy_instance_and_wait(
                test_toml(proxy_id, "proxy-timeout"),
                ConfigFileControl::STATIC_CONFIG,
                Some(timeout_rx),
                Duration::from_millis(80),
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("timed out"));
        assert!(manager.instance(proxy_id).is_none());
        assert!(manager.instance_owner(proxy_id).is_none());
        assert!(manager.config_control(proxy_id).is_none());
        assert_eq!(shutdown_count.load(Ordering::Acquire), 2);

        // Start failure cleans up metadata cleanly.
        fail_prepare.store(true, Ordering::Release);
        let err = manager
            .run_device_proxy_instance_and_wait(
                test_toml(proxy_id, "proxy-start-err"),
                ConfigFileControl::STATIC_CONFIG,
                None,
                Duration::from_secs(5),
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("injected prepare failure"));
        assert!(manager.instance(proxy_id).is_none());
        assert!(manager.instance_owner(proxy_id).is_none());
        assert!(manager.config_control(proxy_id).is_none());
    }
}
