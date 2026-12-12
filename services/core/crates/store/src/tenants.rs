//! Tenants (docs/architecture.md §5.3). Row-level security is on `id`, so a [`TenantTx`]
//! sees and creates only its own tenant.
//!
//! Bootstrap runs as `truvia_app` like everything else: begin a tenant-scoped transaction
//! for a freshly generated tenant id, create the tenant and its project (with their
//! tenant-level audit events), then narrow the same transaction to the project
//! ([`TenantTx::enter_project`]) to create the API key and its project-level audit event.

use time::OffsetDateTime;
use truvia_domain::ids::TenantId;
use truvia_domain::tenancy::{Tenant, TenantStatus};
use truvia_domain::validation::Name;
use uuid::Uuid;

use crate::decode;
use crate::error::StoreError;
use crate::store::TenantTx;

#[derive(sqlx::FromRow)]
struct TenantRow {
    id: Uuid,
    name: String,
    status: String,
    created_at: OffsetDateTime,
}

impl TryFrom<TenantRow> for Tenant {
    type Error = StoreError;

    fn try_from(row: TenantRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: TenantId::from_uuid(row.id),
            name: decode::name(&row.name, "tenants.name")?,
            status: decode::wire::<TenantStatus>(row.status, "tenants.status")?,
            created_at: row.created_at,
        })
    }
}

/// Creates the transaction's own tenant (`id` = the scope's tenant id), `active`.
///
/// Errors: [`StoreError::Conflict`] (`tenant_exists`) if it already exists.
pub async fn insert(tx: &mut TenantTx<'_>, name: &Name) -> Result<Tenant, StoreError> {
    let id = tx.tenant_id();
    let row: TenantRow = sqlx::query_as(
        "INSERT INTO tenants (id, name, status, created_at, updated_at)
         VALUES ($1, $2, $3, now(), now())
         RETURNING id, name, status, created_at",
    )
    .bind(id.as_uuid())
    .bind(name.as_str())
    .bind(TenantStatus::Active.as_str())
    .fetch_one(tx.conn())
    .await?;
    row.try_into()
}

/// Reads the transaction's tenant. Any other id is [`StoreError::NotFound`].
pub async fn get(tx: &mut TenantTx<'_>, id: TenantId) -> Result<Tenant, StoreError> {
    let row: TenantRow = sqlx::query_as(
        "SELECT id, name, status, created_at
           FROM tenants
          WHERE id = $1 AND id = $2",
    )
    .bind(id.as_uuid())
    .bind(tx.tenant_id().as_uuid())
    .fetch_one(tx.conn())
    .await?;
    row.try_into()
}
