#![allow(dead_code)]

use serde::{Deserialize, Serialize};

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PingRequest {
    pub value: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PingResponse {
    pub value: Option<String>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VoidRequest {}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SetClientEnabledRequest {
    pub enabled: bool,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StartVpnRequest {
    pub request_id: Option<String>,
    pub instance_id: Option<String>,
    pub ipv4_addr: Option<String>,
    pub ipv4_addrs: Option<Vec<String>>,
    pub routes: Option<Vec<String>>,
    pub excluded_routes: Option<Vec<String>>,
    pub legacy_routes: Option<Vec<String>>,
    pub dns: Option<String>,
    pub disallowed_applications: Option<Vec<String>>,
    pub mtu: Option<u32>,
    pub http_proxy_host: Option<String>,
    pub http_proxy_port: Option<u16>,
    pub http_proxy_bypass_list: Option<Vec<String>>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Status {
    pub error_msg: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restored_previous_interface: Option<bool>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReconfigureRequestId {
    pub request_id: String,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReconfigureVpnResponse {
    pub stage: String,
    pub fd: Option<i32>,
    pub request_id: Option<String>,
    pub error_msg: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RollbackVpnResponse {
    pub stage: String,
    pub fd: Option<i32>,
    pub request_id: Option<String>,
    pub error_msg: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VpnStatus {
    pub running: bool,
    pub state: Option<String>,
    pub request_id: Option<String>,
    pub instance_id: Option<String>,
    pub established: Option<bool>,
    pub fd: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_fd: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_request_id: Option<String>,
    pub error_msg: Option<String>,
    pub stop_reason: Option<String>,
    pub ipv4_addr: Option<String>,
    pub ipv4_addrs: Option<Vec<String>>,
    pub routes: Option<Vec<String>>,
    pub excluded_routes: Option<Vec<String>>,
    pub legacy_routes: Option<Vec<String>>,
    pub dns: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disallowed_applications: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_proxy_host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_proxy_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_proxy_bypass_list: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub physical_subnets: Option<Vec<String>>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VpnPhysicalNetwork {
    pub network_handle: String,
    #[serde(default)]
    pub interface_name: String,
    #[serde(default)]
    pub is_wifi: bool,
    #[serde(default)]
    pub is_cellular: bool,
    #[serde(default)]
    pub is_primary: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VpnNetworkChangedEvent {
    #[serde(default)]
    pub network_handle: Option<String>,
    #[serde(default)]
    pub network_changed: Option<bool>,
    #[serde(default)]
    pub mtu: Option<u32>,
    #[serde(default)]
    pub is_cellular: Option<bool>,
    #[serde(default)]
    pub dns_servers: Option<Vec<String>>,
    #[serde(default)]
    pub physical_networks: Option<Vec<VpnPhysicalNetwork>>,
    #[serde(default)]
    pub physical_subnets: Option<Vec<String>>,
}

impl VpnStatus {
    pub(crate) fn is_native_stop_notification(&self) -> bool {
        (!self.running && self.state.as_deref() == Some("stopped"))
            || (self.stop_reason.as_deref() == Some("system_revoked")
                && self.state.as_deref() == Some("stopping")
                && self.established != Some(true))
    }
}

#[cfg(test)]
mod tests {
    use super::{VpnNetworkChangedEvent, VpnPhysicalNetwork, VpnStatus};

    #[test]
    fn stop_notifications_accept_early_system_revocation_but_not_normal_transitions() {
        let mut snapshot = VpnStatus {
            running: true,
            state: Some("stopping".to_owned()),
            established: Some(false),
            ..Default::default()
        };
        assert!(!snapshot.is_native_stop_notification());
        snapshot.stop_reason = Some("system_revoked".to_owned());
        assert!(snapshot.is_native_stop_notification());
        snapshot.established = Some(true);
        assert!(!snapshot.is_native_stop_notification());
        snapshot.state = Some("established".to_owned());
        assert!(!snapshot.is_native_stop_notification());
        snapshot.state = Some("stopped".to_owned());
        snapshot.running = false;
        snapshot.established = Some(false);
        snapshot.stop_reason = None;
        assert!(snapshot.is_native_stop_notification());
    }

    #[test]
    fn status_and_network_changed_event_hold_complete_android_snapshot_fields() {
        let status = VpnStatus {
            running: true,
            state: Some("established".to_owned()),
            excluded_routes: Some(vec!["10.0.2.0/23".to_owned()]),
            disallowed_applications: Some(vec!["com.example.app".to_owned()]),
            mtu: Some(9000),
            http_proxy_host: Some("127.0.0.1".to_owned()),
            http_proxy_port: Some(7890),
            http_proxy_bypass_list: Some(vec!["localhost".to_owned(), "10.0.2.0/23".to_owned()]),
            ..Default::default()
        };
        assert!(!status.is_native_stop_notification());
        assert_eq!(status.mtu, Some(9000));
        assert_eq!(status.http_proxy_port, Some(7890));

        let event = VpnNetworkChangedEvent {
            network_handle: Some("4321098765".to_owned()),
            network_changed: Some(true),
            mtu: Some(1400),
            is_cellular: Some(false),
            dns_servers: Some(vec!["223.5.5.5".to_owned()]),
            physical_networks: Some(vec![VpnPhysicalNetwork {
                network_handle: "4321098765".to_owned(),
                interface_name: "wlan0".to_owned(),
                is_wifi: true,
                is_cellular: false,
                is_primary: true,
            }]),
            physical_subnets: Some(vec![
                "10.0.2.0/23".to_owned(),
                "2409:8931:5625:161b::/64".to_owned(),
            ]),
        };
        assert_eq!(event.physical_subnets.as_ref().map(Vec::len), Some(2));
        assert_eq!(event.physical_networks.as_ref().map(Vec::len), Some(1));
    }
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VpnTileActionResponse {
    pub action: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InstalledAppInfo {
    pub package_name: String,
    pub label: String,
    pub is_system: bool,
    pub has_launcher: bool,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InstalledAppsResponse {
    #[serde(default)]
    pub apps: Vec<InstalledAppInfo>,
}
