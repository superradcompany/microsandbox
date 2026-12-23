//! Lightweight C-ABI surface over `sdk/rust` for `dart:ffi` (Flutter/Dart) so
//! Dart reuses the exact same `libmicrosandbox_uniffi` artifact with zero extra
//! binary size — including the full `BridgeContext` lifecycle client.

mod envelope;
mod sandbox;
mod service;
mod snapshot;
mod transport;

//--------------------------------------------------------------------------------------------------
// Re-Exports
//--------------------------------------------------------------------------------------------------

#[allow(unused_imports)]
pub use sandbox::{
    msb_ffi_client_create_sandbox, msb_ffi_client_create_volume, msb_ffi_client_destroy_sandbox,
    msb_ffi_client_exec_sandbox, msb_ffi_client_fs_list, msb_ffi_client_fs_read,
    msb_ffi_client_fs_write, msb_ffi_client_get_sandbox, msb_ffi_client_get_volume,
    msb_ffi_client_kill_sandbox, msb_ffi_client_list_sandboxes, msb_ffi_client_list_volumes,
    msb_ffi_client_release_sandbox_handle, msb_ffi_client_remove_sandbox,
    msb_ffi_client_remove_volume, msb_ffi_client_sandbox_logs, msb_ffi_client_sandbox_metrics,
    msb_ffi_client_sandbox_status, msb_ffi_client_shell_sandbox, msb_ffi_client_ssh_exec,
    msb_ffi_client_start_sandbox, msb_ffi_client_stop_sandbox,
};
#[allow(unused_imports)]
pub use service::{
    msb_ffi_client_create_service, msb_ffi_client_disable_service, msb_ffi_client_enable_service,
    msb_ffi_client_get_service, msb_ffi_client_list_services, msb_ffi_client_remove_service,
    msb_ffi_client_update_service,
};
#[allow(unused_imports)]
pub use snapshot::{
    msb_ffi_client_get_snapshot, msb_ffi_client_list_snapshots, msb_ffi_client_remove_snapshot,
    msb_ffi_client_remove_snapshot_by_id, msb_ffi_client_restore_snapshot,
    msb_ffi_client_sandbox_snapshot,
};
#[allow(unused_imports)]
pub use transport::{
    MsbFfiClient, MsbFfiFreeCallback, MsbFfiRpcCallback, msb_ffi_build_sandbox_config,
    msb_ffi_build_volume_config, msb_ffi_client_free, msb_ffi_client_new, msb_ffi_client_new_cloud,
    msb_ffi_client_new_cloud_with_error, msb_ffi_client_new_local,
    msb_ffi_client_new_local_with_error, msb_ffi_ensure_runtime, msb_ffi_free_string,
    msb_ffi_has_cloud_runtime, msb_ffi_has_local_runtime, msb_ffi_is_runtime_installed,
    msb_ffi_validate_network_policy, msb_ffi_validate_sandbox_name, msb_ffi_version,
};
