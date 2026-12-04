//! RFC 9562 UUIDv7 identities used by durable supervisor records.

use std::time::{SystemTime, UNIX_EPOCH};

use microsandbox_protocol::supervisor::{
    ClientInstanceId, OperationId, SupervisorInstanceId, SupervisorRequestId,
};
use rand::Rng;

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Generate a UUIDv7 operation identity in network byte order.
pub fn new_operation_id() -> OperationId {
    OperationId(uuid_v7_bytes())
}

/// Generate a UUIDv7 identity for one idempotent supervisor request.
pub fn new_supervisor_request_id() -> SupervisorRequestId {
    SupervisorRequestId(uuid_v7_bytes())
}

/// Generate a fresh diagnostic identity for one supervisor client process.
pub fn new_client_instance_id() -> ClientInstanceId {
    let mut bytes = [0; 16];
    rand::rng().fill_bytes(&mut bytes);
    ClientInstanceId(bytes)
}

/// Generate a fresh diagnostic identity for one supervisor process.
pub fn new_supervisor_instance_id() -> SupervisorInstanceId {
    let mut bytes = [0; 16];
    rand::rng().fill_bytes(&mut bytes);
    SupervisorInstanceId(bytes)
}

fn uuid_v7_bytes() -> [u8; 16] {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min((1u128 << 48) - 1) as u64;
    let mut bytes = [0; 16];
    rand::rng().fill_bytes(&mut bytes);
    bytes[..6].copy_from_slice(&millis.to_be_bytes()[2..]);
    bytes[6] = (bytes[6] & 0x0f) | 0x70;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    bytes
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_operation_ids_are_uuid_v7() {
        assert!(new_operation_id().is_uuid_v7());
        assert!(new_supervisor_request_id().is_uuid_v7());
    }
}
