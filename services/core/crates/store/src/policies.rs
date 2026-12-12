//! Policies and their immutable versions (docs/architecture.md §5.5, §6).
//!
//! `policy_versions.spec` stores the fully expanded [`PolicySpec`] as JSONB. The store does
//! not validate specs: callers pass the output of `PolicySpecInput::expand` (or a spec that
//! passes `PolicySpec::validate`).

use serde_json::Value;
use time::OffsetDateTime;
use truvia_domain::ids::{PolicyId, ProjectId, TenantId};
use truvia_domain::policy::PolicySpec;
use truvia_domain::validation::Name;
use uuid::Uuid;

use crate::decode;
use crate::error::StoreError;
use crate::page::{Page, PageRequest};
use crate::store::TenantTx;

/// A policy to create (with version 1).
#[derive(Debug, Clone, PartialEq)]
pub struct NewPolicy {
    /// Display name.
    pub name: Name,
    /// Version 1, fully expanded.
    pub spec: PolicySpec,
}

/// A policy at one version: the API's policy object.
#[derive(Debug, Clone, PartialEq)]
pub struct PolicyRecord {
    /// Id.
    pub id: PolicyId,
    /// Tenant.
    pub tenant_id: TenantId,
    /// Project.
    pub project_id: ProjectId,
    /// Current display name.
    pub name: Name,
    /// The version `spec` belongs to (the current one, except for [`get_version`]).
    pub version: u32,
    /// The policy's current version.
    pub current_version: u32,
    /// The fully expanded spec of `version`.
    pub spec: PolicySpec,
    /// When the policy was created.
    pub created_at: OffsetDateTime,
    /// When the policy last changed (a new version was published).
    pub updated_at: OffsetDateTime,
    /// When `version` was published.
    pub version_created_at: OffsetDateTime,
}

#[derive(sqlx::FromRow)]
struct PolicyRow {
    id: Uuid,
    tenant_id: Uuid,
    project_id: Uuid,
    name: String,
    current_version: i32,
    created_at: OffsetDateTime,
    updated_at: OffsetDateTime,
    version: i32,
    spec: Value,
    version_created_at: OffsetDateTime,
}

impl TryFrom<PolicyRow> for PolicyRecord {
    type Error = StoreError;

    fn try_from(row: PolicyRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: PolicyId::from_uuid(row.id),
            tenant_id: TenantId::from_uuid(row.tenant_id),
            project_id: ProjectId::from_uuid(row.project_id),
            name: decode::name(&row.name, "policies.name")?,
            version: decode::version(row.version, "policy_versions.version")?,
            current_version: decode::version(row.current_version, "policies.current_version")?,
            spec: decode::from_json(row.spec, "policy_versions.spec")?,
            created_at: row.created_at,
            updated_at: row.updated_at,
            version_created_at: row.version_created_at,
        })
    }
}

#[derive(sqlx::FromRow)]
struct PolicyHeadRow {
    id: Uuid,
    tenant_id: Uuid,
    project_id: Uuid,
    name: String,
    current_version: i32,
    created_at: OffsetDateTime,
    updated_at: OffsetDateTime,
}

/// The SELECT list and join shared by the reads: a policy with one of its versions.
macro_rules! policy_select {
    () => {
        "SELECT p.id, p.tenant_id, p.project_id, p.name, p.current_version, p.created_at,
                p.updated_at, v.version, v.spec, v.created_at AS version_created_at
           FROM policies AS p
           JOIN policy_versions AS v
             ON v.tenant_id = p.tenant_id
            AND v.project_id = p.project_id
            AND v.policy_id = p.id "
    };
}

/// Inserts one version row; returns its creation time.
async fn insert_version(
    tx: &mut TenantTx<'_>,
    policy_id: PolicyId,
    version: i32,
    spec: &PolicySpec,
) -> Result<OffsetDateTime, StoreError> {
    let (tenant_id, project_id) = tx.project_scope()?;
    let spec = decode::to_json(spec, "the policy spec")?;
    let created_at: OffsetDateTime = sqlx::query_scalar(
        "INSERT INTO policy_versions (tenant_id, project_id, policy_id, version, spec, created_at)
         VALUES ($1, $2, $3, $4, $5, now())
         RETURNING created_at",
    )
    .bind(tenant_id.as_uuid())
    .bind(project_id.as_uuid())
    .bind(policy_id.as_uuid())
    .bind(version)
    .bind(spec)
    .fetch_one(tx.conn())
    .await?;
    Ok(created_at)
}

fn record(
    head: PolicyHeadRow,
    spec: &PolicySpec,
    version_created_at: OffsetDateTime,
) -> Result<PolicyRecord, StoreError> {
    let version = decode::version(head.current_version, "policies.current_version")?;
    Ok(PolicyRecord {
        id: PolicyId::from_uuid(head.id),
        tenant_id: TenantId::from_uuid(head.tenant_id),
        project_id: ProjectId::from_uuid(head.project_id),
        name: decode::name(&head.name, "policies.name")?,
        version,
        current_version: version,
        spec: spec.clone(),
        created_at: head.created_at,
        updated_at: head.updated_at,
        version_created_at,
    })
}

/// Creates a policy and its version 1 in the transaction's project. Audit
/// (`policy.created`) is the caller's.
pub async fn create(tx: &mut TenantTx<'_>, policy: &NewPolicy) -> Result<PolicyRecord, StoreError> {
    let (tenant_id, project_id) = tx.project_scope()?;
    let head: PolicyHeadRow = sqlx::query_as(
        "INSERT INTO policies (id, tenant_id, project_id, name, current_version, created_at, updated_at)
         VALUES ($1, $2, $3, $4, 1, now(), now())
         RETURNING id, tenant_id, project_id, name, current_version, created_at, updated_at",
    )
    .bind(PolicyId::new().as_uuid())
    .bind(tenant_id.as_uuid())
    .bind(project_id.as_uuid())
    .bind(policy.name.as_str())
    .fetch_one(tx.conn())
    .await?;
    let id = PolicyId::from_uuid(head.id);
    let version_created_at = insert_version(tx, id, head.current_version, &policy.spec).await?;
    record(head, &policy.spec, version_created_at)
}

/// Reads a policy at its current version.
pub async fn get(tx: &mut TenantTx<'_>, id: PolicyId) -> Result<PolicyRecord, StoreError> {
    let (tenant_id, project_id) = tx.project_scope()?;
    let row: PolicyRow = sqlx::query_as(concat!(
        policy_select!(),
        "AND v.version = p.current_version
          WHERE p.id = $1 AND p.tenant_id = $2 AND p.project_id = $3"
    ))
    .bind(id.as_uuid())
    .bind(tenant_id.as_uuid())
    .bind(project_id.as_uuid())
    .fetch_one(tx.conn())
    .await?;
    row.try_into()
}

/// Reads one immutable version of a policy, e.g. the one a session pins.
pub async fn get_version(
    tx: &mut TenantTx<'_>,
    id: PolicyId,
    version: u32,
) -> Result<PolicyRecord, StoreError> {
    let (tenant_id, project_id) = tx.project_scope()?;
    let Ok(version) = i32::try_from(version) else {
        return Err(StoreError::NotFound);
    };
    let row: PolicyRow = sqlx::query_as(concat!(
        policy_select!(),
        "AND v.version = $4
          WHERE p.id = $1 AND p.tenant_id = $2 AND p.project_id = $3"
    ))
    .bind(id.as_uuid())
    .bind(tenant_id.as_uuid())
    .bind(project_id.as_uuid())
    .bind(version)
    .fetch_one(tx.conn())
    .await?;
    row.try_into()
}

/// Lists the project's policies at their current versions, newest first.
pub async fn list(
    tx: &mut TenantTx<'_>,
    page: PageRequest<PolicyId>,
) -> Result<Page<PolicyRecord, PolicyId>, StoreError> {
    let (tenant_id, project_id) = tx.project_scope()?;
    let rows: Vec<PolicyRow> = sqlx::query_as(concat!(
        policy_select!(),
        "AND v.version = p.current_version
          WHERE p.tenant_id = $1 AND p.project_id = $2
            AND p.id < coalesce($3, 'ffffffff-ffff-ffff-ffff-ffffffffffff'::uuid)
          ORDER BY p.id DESC
          LIMIT $4"
    ))
    .bind(tenant_id.as_uuid())
    .bind(project_id.as_uuid())
    .bind(page.cursor.map(PolicyId::as_uuid))
    .bind(page.fetch_limit())
    .fetch_all(tx.conn())
    .await?;
    let items = rows
        .into_iter()
        .map(PolicyRecord::try_from)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Page::from_fetched(
        items,
        page.effective_limit(),
        |policy| policy.id,
    ))
}

/// Publishes `spec` as version `current + 1` and makes it current:
/// `UPDATE policies SET current_version = current_version + 1 … RETURNING`, then `INSERT`
/// the version. The `UPDATE` takes the policy's row lock, so concurrent publishers
/// serialize and versions are gap-free and monotonic. Audit (`policy.version_created`) is
/// the caller's.
pub async fn publish_version(
    tx: &mut TenantTx<'_>,
    id: PolicyId,
    spec: &PolicySpec,
) -> Result<PolicyRecord, StoreError> {
    let (tenant_id, project_id) = tx.project_scope()?;
    let head: PolicyHeadRow = sqlx::query_as(
        "UPDATE policies
            SET current_version = current_version + 1, updated_at = now()
          WHERE id = $1 AND tenant_id = $2 AND project_id = $3
         RETURNING id, tenant_id, project_id, name, current_version, created_at, updated_at",
    )
    .bind(id.as_uuid())
    .bind(tenant_id.as_uuid())
    .bind(project_id.as_uuid())
    .fetch_one(tx.conn())
    .await?;
    let version_created_at = insert_version(tx, id, head.current_version, spec).await?;
    record(head, spec, version_created_at)
}
