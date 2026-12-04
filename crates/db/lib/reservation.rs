//! Host-owned reservation bookkeeping. This module does not establish process termination.
//!
//! Allocation rows remain in the ordinary CPU/writeback tables so direct allocators count them.
//! A supervised allocator must not publish a reclaimable lease file for these rows. Removing a
//! reservation requires independent exact-run termination/backing reconciliation by the host;
//! neither a terminal catalog status nor a runtime's own acknowledgement is sufficient evidence.

use sea_orm::{
    ConnectionTrait, DatabaseTransaction, DbBackend, DbErr, Statement, TransactionTrait,
};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Stable owner of resources prepared for one specific runtime boot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReservationOwner {
    /// Catalog run identity (not an OS PID).
    pub run_id: i32,
    /// Sandbox incarnation; a replacement with the same name has another lineage.
    pub sandbox_lineage_id: [u8; 16],
    /// One boot, preserved across supervisor replacement.
    pub runtime_boot_id: [u8; 16],
}

/// Existing allocator whose capacity rows a reservation protects.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResourceKind {
    /// CPU placement and its associated NUMA memory promises.
    Cpu,
    /// Membership in the bounded-writeback pressure pool.
    Writeback,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl ResourceKind {
    /// Stable private catalog spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cpu => "cpu",
            Self::Writeback => "writeback",
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Insert durable ownership in the SAME transaction that publishes the allocation and capacity.
///
/// The caller must keep this allocation's canonical lease path absent. No runtime receives a
/// lock capable of freeing this claim. Dropping a coordinator handle does not delete this row.
/// Duplicate admission is an error; callers recover the original allocation rather than invent
/// another one. Database triggers independently verify the run, lineage and allocation identity.
pub async fn claim(
    transaction: &DatabaseTransaction,
    kind: ResourceKind,
    allocation_id: &str,
    owner: ReservationOwner,
) -> Result<(), DbErr> {
    validate(allocation_id, owner)?;
    transaction.execute_raw(Statement::from_sql_and_values(
        DbBackend::Sqlite,
        "INSERT INTO supervisor_resource_reservation (resource_kind, allocation_id, run_id, sandbox_lineage_id, runtime_boot_id) VALUES (?, ?, ?, ?, ?)",
        [kind.as_str().into(), allocation_id.into(), owner.run_id.into(), owner.sandbox_lineage_id.to_vec().into(), owner.runtime_boot_id.to_vec().into()],
    )).await?;
    Ok(())
}

/// Retire already-reconciled ownership and its capacity rows atomically.
///
/// This is a storage primitive for the trusted host, NOT a termination check. Before calling,
/// the host must fence the exact run/descendants and finish required backing synchronization
/// while retaining lifecycle exclusion. Unknown liveness or failed synchronization must never
/// reach this function. The runtime must not have access to this database API or its connection.
/// A mismatched/missing owner fails without mutation; no name-based or run-ID-only release exists.
pub async fn retire_reconciled(
    transaction: &DatabaseTransaction,
    kind: ResourceKind,
    allocation_id: &str,
    owner: ReservationOwner,
) -> Result<(), DbErr> {
    validate(allocation_id, owner)?;
    // Use a savepoint so even a caller that catches an error cannot commit partial retirement.
    let transaction = transaction.begin().await?;
    let result = transaction.execute_raw(Statement::from_sql_and_values(
        DbBackend::Sqlite,
        "DELETE FROM supervisor_resource_reservation WHERE resource_kind = ? AND allocation_id = ? AND run_id = ? AND sandbox_lineage_id = ? AND runtime_boot_id = ?",
        [kind.as_str().into(), allocation_id.into(), owner.run_id.into(), owner.sandbox_lineage_id.to_vec().into(), owner.runtime_boot_id.to_vec().into()],
    )).await?;
    if result.rows_affected() != 1 {
        return Err(DbErr::Custom(
            "supervised reservation owner changed or is missing".into(),
        ));
    }
    // Table names come only from this closed enum, never from a caller-controlled string.
    let table = match kind {
        ResourceKind::Cpu => "cpu_allocation",
        ResourceKind::Writeback => "writeback_allocation",
    };
    let result = transaction
        .execute_raw(Statement::from_sql_and_values(
            DbBackend::Sqlite,
            format!("DELETE FROM {table} WHERE id = ? AND run_id = ?"),
            [allocation_id.into(), owner.run_id.into()],
        ))
        .await?;
    if result.rows_affected() != 1 {
        return Err(DbErr::Custom(
            "supervised allocation is missing; roll back retirement".into(),
        ));
    }
    transaction.commit().await
}

fn validate(allocation_id: &str, owner: ReservationOwner) -> Result<(), DbErr> {
    if allocation_id.len() != 32
        || !allocation_id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        || owner.run_id <= 0
        || owner.sandbox_lineage_id == [0; 16]
        || owner.runtime_boot_id == [0; 16]
    {
        return Err(DbErr::Custom(
            "invalid supervised reservation identity".into(),
        ));
    }
    Ok(())
}
