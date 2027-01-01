const COMMANDS: &[&str] = &[
    "ping",
    "prepare_vpn",
    "start_vpn",
    "reconfigure_vpn",
    "finalize_reconfigure_vpn",
    "rollback_reconfigure_vpn",
    "stop_vpn",
    "set_client_enabled",
    "get_vpn_status",
    "consume_vpn_tile_action",
    "registerListener",
];

fn main() {
    tauri_plugin::Builder::new(COMMANDS)
        .android_path("android")
        .ios_path("ios")
        .build();
}
