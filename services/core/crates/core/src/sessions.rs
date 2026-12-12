//! Verification sessions, as the business manages them (docs/architecture.md §5.6, §10;
//! docs/api/v1.md "Verification sessions").

use std::fmt;
use std::sync::Arc;

use serde_json::Value;
use tracing::info;
use truvia_domain::audit::{
    AuditActor, AuditMetadata, AuditTarget, NoMetadata, SessionCreatedMetadata,
    SessionEndedMetadata,
};
use truvia_domain::credentials::ClientToken;
use truvia_domain::errors::{FieldError, FieldErrorCode};
use truvia_domain::ids::{PolicyId, SessionId};
use truvia_domain::session::SessionEvent;
use truvia_domain::validation::{ExternalRef, Metadata, ReturnUrl};
use truvia_store::StoreError;
use truvia_store::sessions::{self, NewSession, SessionListQuery, TransitionResult};

use crate::error::CoreError;
use crate::lifecycle::{
    MAX_ROUNDS, Next, contention, log_expiry, next_step, record_expiry, settle,
};
use crate::principal::{Principal, RequestCtx};
use crate::shared::{Shared, audit, outbox_for};
use crate::views::{ClientCredential, CreatedSession, Page, PageParams, SessionView};

/// `POST /v1/verification-sessions`: the request body's fields, as submitted. Every field
/// is validated here so errors are reported per field (422).
///
/// `external_ref`, `return_url` and `metadata` are personal data: `Debug` shows only which
/// fields are present.
#[derive(Clone, PartialEq, Default)]
pub struct CreateSession {
    /// `policy_id`: required; a policy of the principal's project, whose current version is
    /// pinned.
    pub policy_id: Option<String>,
    /// `external_ref`: optional, `[A-Za-z0-9_.:-]{1,128}`.
    pub external_ref: Option<String>,
    /// `return_url`: optional; absolute, `https` for live projects (test projects may also
    /// use `http` on `localhost`, `127.0.0.1` or `[::1]`), at most 2048 characters, no
    /// userinfo or fragment.
    pub return_url: Option<String>,
    /// `metadata`: optional flat object (JSON `null` counts as absent).
    pub metadata: Option<Value>,
}

impl fmt::Debug for CreateSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let present = |value: bool| if value { "[REDACTED]" } else { "None" };
        f.debug_struct("CreateSession")
            .field("policy_id", &present(self.policy_id.is_some()))
            .field("external_ref", &present(self.external_ref.is_some()))
            .field("return_url", &present(self.return_url.is_some()))
            .field("metadata", &present(self.metadata.is_some()))
            .finish()
    }
}

/// `GET /v1/verification-sessions`: pagination and the optional exact `external_ref`
/// filter (a query parameter, so the API validates it and answers 400 when malformed).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ListSessions {
    /// Page size and cursor.
    pub page: PageParams<SessionId>,
    /// Only sessions with exactly this reference (to find a data subject's sessions).
    pub external_ref: Option<ExternalRef>,
}

/// Session use cases of the business API. Every method requires an API-key principal and
/// works in its project; sessions of other projects and tenants are
/// [`CoreError::NotFound`].
///
/// Every read and write first applies lazy expiry (persisted in its own transaction, even
/// when the write then fails with [`CoreError::InvalidState`]) and recovery of a
/// `processing` session past its deadline.
#[derive(Clone)]
pub struct SessionService {
    shared: Arc<Shared>,
}

impl fmt::Debug for SessionService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionService").finish_non_exhaustive()
    }
}

fn unknown_policy() -> FieldError {
    FieldError::new(
        "policy_id",
        FieldErrorCode::InvalidValue,
        "must be a policy of this project",
    )
}

impl SessionService {
    pub(crate) const fn new(shared: Arc<Shared>) -> Self {
        Self { shared }
    }

    /// Creates a session: validates the body, generates the client token (only its HMAC is
    /// stored), pins the policy's current version, computes `expires_at` and `purge_after`
    /// with the database clock, and writes audit `session.created {policy_id,
    /// policy_version}`. Returns the session view and the one-time client credential
    /// (`url = {verify_base_url}/s/{token}`).
    ///
    /// Errors: [`CoreError::Validation`] listing every invalid field; an unknown policy is
    /// reported as `policy_id` / `invalid_value`.
    pub async fn create(
        &self,
        principal: &Principal,
        input: CreateSession,
        ctx: &RequestCtx,
    ) -> Result<CreatedSession, CoreError> {
        let api_key = principal.api_key()?;
        let CreateSession {
            policy_id,
            external_ref,
            return_url,
            metadata,
        } = input;
        let mut errors = Vec::new();
        let policy_id = match policy_id.as_deref().map(str::parse::<PolicyId>) {
            Some(Ok(id)) => Some(id),
            Some(Err(_)) => {
                errors.push(FieldError::new(
                    "policy_id",
                    FieldErrorCode::InvalidFormat,
                    "must be a policy id: pol_ followed by 32 lowercase hex characters",
                ));
                None
            }
            None => {
                errors.push(FieldError::new(
                    "policy_id",
                    FieldErrorCode::Required,
                    "is required",
                ));
                None
            }
        };
        let external_ref = match external_ref.as_deref().map(ExternalRef::parse).transpose() {
            Ok(external_ref) => external_ref,
            Err(error) => {
                errors.push(error);
                None
            }
        };
        let return_url = match return_url
            .as_deref()
            .map(|url| ReturnUrl::parse(url, principal.environment))
            .transpose()
        {
            Ok(return_url) => return_url,
            Err(error) => {
                errors.push(error);
                None
            }
        };
        let metadata = match metadata {
            None | Some(Value::Null) => Metadata::default(),
            Some(value) => Metadata::parse(value).unwrap_or_else(|mut metadata_errors| {
                errors.append(&mut metadata_errors);
                Metadata::default()
            }),
        };
        let (Some(policy_id), true) = (policy_id, errors.is_empty()) else {
            return Err(CoreError::Validation(errors));
        };

        let token = ClientToken::generate()
            .map_err(|_| CoreError::Internal("the OS random number generator failed".into()))?;
        let mut tx = self.shared.store.begin(principal.scope()).await?;
        let aggregate = match sessions::insert(
            &mut tx,
            &NewSession {
                policy_id,
                external_ref,
                return_url,
                metadata,
                client_token_hash: self.shared.hasher.hash_client_token(&token),
            },
        )
        .await
        {
            Ok(aggregate) => aggregate,
            Err(StoreError::NotFound) => return Err(CoreError::field(unknown_policy())),
            Err(other) => return Err(other.into()),
        };
        let session = &aggregate.session;
        audit(
            &mut tx,
            AuditActor::ApiKey(api_key),
            AuditTarget::Session(session.id),
            AuditMetadata::SessionCreated(SessionCreatedMetadata {
                policy_id: session.policy_id,
                policy_version: session.policy_version,
            }),
            ctx,
        )
        .await?;
        tx.commit().await?;
        info!(
            session_id = %session.id,
            policy_id = %session.policy_id,
            policy_version = session.policy_version,
            "session created"
        );
        let url = self.shared.settings.client_url(token.expose_secret());
        Ok(CreatedSession {
            session: SessionView::new(aggregate, principal.environment),
            client: ClientCredential::new(token, url),
        })
    }

    /// Lists the project's sessions, newest first, optionally only those with an exact
    /// `external_ref`. First expires every due session of the project with one set-based
    /// update (audit `session.expired` and outbox `verification_session.expired` each) in its
    /// own transaction. Then, after reading the page, settles each listed session that is
    /// still due by the page's clock: one that reached `expires_at` after the set-based
    /// update read the clock is expired, and a `processing` session past its deadline is
    /// finalized, so no listed session contradicts its own timestamps.
    pub async fn list(
        &self,
        principal: &Principal,
        input: ListSessions,
        ctx: &RequestCtx,
    ) -> Result<Page<SessionView, SessionId>, CoreError> {
        principal.api_key()?;
        let scope = principal.scope();

        let mut tx = self.shared.store.begin(scope).await?;
        let expired = sessions::expire_due(&mut tx).await?;
        for transition in &expired {
            record_expiry(&mut tx, transition, ctx).await?;
        }
        tx.commit().await?;
        expired.iter().for_each(log_expiry);

        let query = SessionListQuery {
            page: input.page.request(),
            external_ref: input.external_ref,
        };
        let mut tx = self.shared.store.begin(scope).await?;
        let page = sessions::list(&mut tx, &query).await?;
        tx.rollback().await?;

        let mut items = Vec::with_capacity(page.items.len());
        for aggregate in page.items {
            let due = aggregate.session.expiry_due() || aggregate.session.recovery_due();
            let aggregate = if due {
                match settle(&self.shared, scope, aggregate.session.id, ctx).await {
                    Ok(settled) => settled,
                    // Redacted in the meantime: it is no longer listed.
                    Err(CoreError::NotFound) => continue,
                    Err(other) => return Err(other),
                }
            } else {
                aggregate
            };
            items.push(SessionView::new(aggregate, principal.environment));
        }
        Ok(Page {
            items,
            has_more: page.has_more,
            next_cursor: page.next_cursor,
        })
    }

    /// Reads a session with its checks and current decision, after lazy expiry and recovery.
    ///
    /// Errors: [`CoreError::NotFound`].
    pub async fn get(
        &self,
        principal: &Principal,
        input: SessionId,
        ctx: &RequestCtx,
    ) -> Result<SessionView, CoreError> {
        principal.api_key()?;
        let aggregate = settle(&self.shared, principal.scope(), input, ctx).await?;
        Ok(SessionView::new(aggregate, principal.environment))
    }

    /// Cancels a `created` or `in_progress` session, with audit `session.canceled
    /// {from_status}` and outbox `verification_session.canceled` in the same transaction.
    /// Canceling a canceled session is an idempotent success with the current view.
    ///
    /// Errors: [`CoreError::InvalidState`] from any other status (including a session that
    /// lazy expiry just expired); [`CoreError::NotFound`].
    pub async fn cancel(
        &self,
        principal: &Principal,
        input: SessionId,
        ctx: &RequestCtx,
    ) -> Result<SessionView, CoreError> {
        let api_key = principal.api_key()?;
        let scope = principal.scope();
        for _ in 0..MAX_ROUNDS {
            let mut tx = self.shared.store.begin(scope).await?;
            match sessions::cancel(&mut tx, input).await? {
                TransitionResult::Applied(canceled) => {
                    audit(
                        &mut tx,
                        AuditActor::ApiKey(api_key),
                        AuditTarget::Session(input),
                        AuditMetadata::SessionCanceled(SessionEndedMetadata {
                            from_status: canceled.from_status,
                        }),
                        ctx,
                    )
                    .await?;
                    outbox_for(&mut tx, &canceled.session).await?;
                    let aggregate = sessions::get(&mut tx, input).await?;
                    tx.commit().await?;
                    info!(
                        session_id = %input,
                        from_status = %canceled.from_status,
                        "session canceled"
                    );
                    return Ok(SessionView::new(aggregate, principal.environment));
                }
                TransitionResult::NotFound => return Err(CoreError::NotFound),
                TransitionResult::NotApplied { .. } => {
                    tx.rollback().await?;
                    let aggregate = settle(&self.shared, scope, input, ctx).await?;
                    match next_step(aggregate.session.status, SessionEvent::Cancel)? {
                        Next::NoOp => {
                            return Ok(SessionView::new(aggregate, principal.environment));
                        }
                        Next::Retry => {}
                    }
                }
            }
        }
        Err(contention(input))
    }

    /// Redacts a session (`POST …/redact`, 204): after lazy expiry and recovery, cancels it
    /// when it is still active (audit `session.canceled` and outbox
    /// `verification_session.canceled`), sets `purge_after = now()` so it disappears
    /// everywhere at once, and writes audit `session.redaction_requested`. The aggregate is
    /// physically deleted by the next retention purge.
    ///
    /// Errors: [`CoreError::NotFound`] for an unknown session, and for one already redacted
    /// (a retry should treat 404 as success).
    pub async fn redact(
        &self,
        principal: &Principal,
        input: SessionId,
        ctx: &RequestCtx,
    ) -> Result<(), CoreError> {
        let api_key = principal.api_key()?;
        let scope = principal.scope();
        // Lazy expiry and recovery first, each in its own transaction.
        settle(&self.shared, scope, input, ctx).await?;

        let mut tx = self.shared.store.begin(scope).await?;
        // If the session reached `expires_at` since it was settled, record the expiry
        // here: within one transaction the database clock is fixed, so expiry and the
        // redaction's cancel are mutually exclusive and never both skipped.
        let expired = match sessions::expire(&mut tx, input).await? {
            TransitionResult::Applied(expired) => {
                record_expiry(&mut tx, &expired, ctx).await?;
                Some(expired)
            }
            TransitionResult::NotApplied { .. } => None,
            TransitionResult::NotFound => return Err(CoreError::NotFound),
        };
        let redacted = sessions::redact(&mut tx, input).await?;
        let actor = AuditActor::ApiKey(api_key);
        let target = AuditTarget::Session(input);
        if redacted.canceled {
            audit(
                &mut tx,
                actor,
                target,
                AuditMetadata::SessionCanceled(SessionEndedMetadata {
                    from_status: redacted.from_status,
                }),
                ctx,
            )
            .await?;
            outbox_for(&mut tx, &redacted.session).await?;
        }
        audit(
            &mut tx,
            actor,
            target,
            AuditMetadata::SessionRedactionRequested(NoMetadata {}),
            ctx,
        )
        .await?;
        tx.commit().await?;
        if let Some(expired) = &expired {
            log_expiry(expired);
        }
        info!(
            session_id = %input,
            from_status = %redacted.from_status,
            canceled = redacted.canceled,
            "session redaction requested"
        );
        Ok(())
    }
}
