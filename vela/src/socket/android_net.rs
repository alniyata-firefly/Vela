#[cfg(target_os = "android")]
use std::io;
use std::sync::RwLock;

/// Snapshot of an Android physical underlying `ConnectivityManager` network reported by
/// `TauriVpnService`, used to bind sockets cleanly via NDK `android_setsocknetwork(net_handle_t, fd)`
/// without requiring privileged `SO_BINDTODEVICE`.
#[derive(Clone, Debug, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
pub struct AndroidPhysicalNetwork {
    pub network_handle: u64,
    pub interface_name: String,
    pub is_wifi: bool,
    pub is_cellular: bool,
    pub is_primary: bool,
}

static ANDROID_PHYSICAL_NETWORKS: RwLock<Vec<AndroidPhysicalNetwork>> = RwLock::new(Vec::new());

/// Replace the active Android physical network table with the latest ranked snapshot from
/// `TauriVpnService` and propagate the primary handle to `vela-proxy-compat`.
pub fn set_android_physical_networks(networks: Vec<AndroidPhysicalNetwork>) {
    let mut normalized = Vec::with_capacity(networks.len());
    for mut net in networks {
        if net.network_handle == 0 {
            continue;
        }
        net.interface_name = net.interface_name.trim().to_owned();
        if normalized
            .iter()
            .any(|existing: &AndroidPhysicalNetwork| existing.network_handle == net.network_handle)
        {
            continue;
        }
        normalized.push(net);
    }

    let primary_handle = select_handle_from_slice(&normalized, None);
    {
        let mut guard = ANDROID_PHYSICAL_NETWORKS
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = normalized;
    }

    #[cfg(feature = "proxy-compat")]
    vela_proxy_compat::transport::set_android_primary_network_handle(primary_handle);
    #[cfg(feature = "reality")]
    vela_reality::set_android_primary_network_handle(primary_handle);
    #[cfg(not(any(feature = "proxy-compat", feature = "reality")))]
    let _ = primary_handle;
}

pub fn list_android_physical_networks() -> Vec<AndroidPhysicalNetwork> {
    ANDROID_PHYSICAL_NETWORKS
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
}

#[cfg(any(target_os = "android", test))]
pub(crate) fn has_registered_networks() -> bool {
    !ANDROID_PHYSICAL_NETWORKS
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .is_empty()
}

fn select_handle_from_slice(
    networks: &[AndroidPhysicalNetwork],
    iface_hint: Option<&str>,
) -> Option<u64> {
    let hint = iface_hint.map(str::trim).filter(|s| !s.is_empty());
    if let Some(name) = hint {
        return networks
            .iter()
            .find(|net| net.is_primary && net.interface_name == name)
            .or_else(|| networks.iter().find(|net| net.interface_name == name))
            .map(|net| net.network_handle);
    }
    networks
        .iter()
        .find(|net| net.is_primary)
        .or_else(|| networks.first())
        .map(|net| net.network_handle)
}

/// Resolve an Android `net_handle_t` from the active physical network snapshot.
/// When `iface_hint` is `Some(name)`, strict matching is enforced (no fallback to other interfaces).
#[cfg(any(target_os = "android", test))]
pub(crate) fn resolve_network_handle(iface_hint: Option<&str>) -> Option<u64> {
    let guard = ANDROID_PHYSICAL_NETWORKS
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    select_handle_from_slice(&guard, iface_hint)
}

#[cfg(target_os = "android")]
#[link(name = "android")]
unsafe extern "C" {
    fn android_setsocknetwork(network: u64, fd: nix::libc::c_int) -> nix::libc::c_int;
}

#[cfg(target_os = "android")]
fn call_android_setsocknetwork(network_handle: u64, fd: nix::libc::c_int) -> io::Result<()> {
    let rc = unsafe { android_setsocknetwork(network_handle, fd) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Strictly bind a socket to the Android physical `Network` matching `dev_name` using NDK
/// `android_setsocknetwork`. If no physical networks have been registered by `TauriVpnService`
/// (e.g. standalone rooted CLI process), falls back to `SO_BINDTODEVICE`.
#[cfg(target_os = "android")]
pub(crate) fn bind_socket_to_android_device(
    socket: &socket2::Socket,
    dev_name: &str,
) -> io::Result<()> {
    use std::os::fd::AsRawFd;

    if let Some(handle) = resolve_network_handle(Some(dev_name)) {
        return call_android_setsocknetwork(handle, socket.as_raw_fd());
    }
    if has_registered_networks() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("android underlying network handle not found for interface {dev_name}"),
        ));
    }
    socket.bind_device(Some(dev_name.as_bytes()))
}

/// Best-effort bind an outbound socket to the winning Android primary physical network so
/// make-before-break Wi-Fi <-> 5G transitions (`onLosing`) take effect immediately.
#[cfg(target_os = "android")]
pub(crate) fn bind_socket_to_primary_network_best_effort(socket: &socket2::Socket) {
    use std::os::fd::AsRawFd;

    if let Some(handle) = resolve_network_handle(None) {
        if let Err(error) = call_android_setsocknetwork(handle, socket.as_raw_fd()) {
            tracing::debug!(
                network_handle = handle,
                ?error,
                "best-effort android_setsocknetwork failed"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serial_test::serial;

    #[test]
    #[serial]
    fn android_physical_network_registry_dedups_and_resolves_primary_and_interface() {
        set_android_physical_networks(Vec::new());
        assert!(!has_registered_networks());
        assert_eq!(resolve_network_handle(None), None);

        let wifi_handle = 0x0000_0064_000f_acadu64;
        let cell_handle = 0x0000_0065_000f_acadu64;
        set_android_physical_networks(vec![
            AndroidPhysicalNetwork {
                network_handle: 0,
                interface_name: "invalid0".to_owned(),
                is_wifi: false,
                is_cellular: false,
                is_primary: true,
            },
            AndroidPhysicalNetwork {
                network_handle: wifi_handle,
                interface_name: " wlan0 ".to_owned(),
                is_wifi: true,
                is_cellular: false,
                is_primary: true,
            },
            AndroidPhysicalNetwork {
                network_handle: wifi_handle,
                interface_name: "wlan0".to_owned(),
                is_wifi: true,
                is_cellular: false,
                is_primary: false,
            },
            AndroidPhysicalNetwork {
                network_handle: cell_handle,
                interface_name: "rmnet_data0".to_owned(),
                is_wifi: false,
                is_cellular: true,
                is_primary: false,
            },
        ]);

        assert!(has_registered_networks());
        assert_eq!(list_android_physical_networks().len(), 2);
        assert_eq!(resolve_network_handle(None), Some(wifi_handle));
        assert_eq!(resolve_network_handle(Some("wlan0")), Some(wifi_handle));
        assert_eq!(
            resolve_network_handle(Some("rmnet_data0")),
            Some(cell_handle)
        );
        // Strict interface lookup must not silently fall back to primary.
        assert_eq!(resolve_network_handle(Some("eth0")), None);

        #[cfg(feature = "proxy-compat")]
        assert_eq!(
            vela_proxy_compat::transport::android_primary_network_handle(),
            Some(wifi_handle)
        );
        #[cfg(feature = "reality")]
        assert_eq!(
            vela_reality::android_primary_network_handle(),
            Some(wifi_handle)
        );

        // Simulate Wi-Fi onLosing -> 5G promoted to primary.
        set_android_physical_networks(vec![
            AndroidPhysicalNetwork {
                network_handle: cell_handle,
                interface_name: "rmnet_data0".to_owned(),
                is_wifi: false,
                is_cellular: true,
                is_primary: true,
            },
            AndroidPhysicalNetwork {
                network_handle: wifi_handle,
                interface_name: "wlan0".to_owned(),
                is_wifi: true,
                is_cellular: false,
                is_primary: false,
            },
        ]);
        assert_eq!(resolve_network_handle(None), Some(cell_handle));
        assert_eq!(resolve_network_handle(Some("wlan0")), Some(wifi_handle));
        #[cfg(feature = "proxy-compat")]
        assert_eq!(
            vela_proxy_compat::transport::android_primary_network_handle(),
            Some(cell_handle)
        );
        #[cfg(feature = "reality")]
        assert_eq!(
            vela_reality::android_primary_network_handle(),
            Some(cell_handle)
        );

        set_android_physical_networks(Vec::new());
        assert!(!has_registered_networks());
        #[cfg(feature = "proxy-compat")]
        assert_eq!(
            vela_proxy_compat::transport::android_primary_network_handle(),
            None
        );
        #[cfg(feature = "reality")]
        assert_eq!(vela_reality::android_primary_network_handle(), None);
    }
}
