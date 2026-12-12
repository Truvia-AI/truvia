-- Truvia migration 4: pre-authentication lookups and the retention purge
-- (docs/architecture.md §5.4, §6.1, §10).
--
-- These SECURITY DEFINER functions run as the owner (migration) role, which is not subject
-- to RLS. Each pins search_path = public, pg_temp and schema-qualifies every table, so a
-- caller cannot redirect them with objects of its own. EXECUTE is revoked from PUBLIC and
-- granted to truvia_app only.

-- The API key with this lookup hash, only while it is usable (§5.4): not revoked, not past
-- expires_at, and its tenant is active. The project environment is returned so the caller
-- can require it to match the key's tvsk_live_/tvsk_test_ prefix.
CREATE FUNCTION auth_resolve_api_key(p_key_hash bytea)
    RETURNS TABLE (api_key_id uuid, tenant_id uuid, project_id uuid, environment text)
    LANGUAGE sql
    STABLE
    SECURITY DEFINER
    SET search_path = public, pg_temp
AS $$
    SELECT k.id, k.tenant_id, k.project_id, p.environment
      FROM public.api_keys AS k
      JOIN public.projects AS p
        ON p.tenant_id = k.tenant_id
       AND p.id = k.project_id
      JOIN public.tenants AS t
        ON t.id = k.tenant_id
     WHERE k.key_hash = p_key_hash
       AND k.revoked_at IS NULL
       AND (k.expires_at IS NULL OR k.expires_at > now())
       AND t.status = 'active'
$$;

-- The session with this client token hash, only while now() < expires_at (whatever the
-- status; the token is never extended), the session is not past purge_after (redacted or
-- due for purge), and its tenant is active.
CREATE FUNCTION auth_resolve_client_token(p_token_hash bytea)
    RETURNS TABLE (session_id uuid, tenant_id uuid, project_id uuid)
    LANGUAGE sql
    STABLE
    SECURITY DEFINER
    SET search_path = public, pg_temp
AS $$
    SELECT s.id, s.tenant_id, s.project_id
      FROM public.verification_sessions AS s
      JOIN public.tenants AS t
        ON t.id = s.tenant_id
     WHERE s.client_token_hash = p_token_hash
       AND s.expires_at > now()
       AND s.purge_after > now()
       AND t.status = 'active'
$$;

-- A UUIDv7 (RFC 9562: 48-bit Unix milliseconds, version 7, random tail) for the rows the
-- purge writes itself. Ids are otherwise generated in Rust; PostgreSQL 16 has no uuidv7().
-- Not granted to anyone: only functions owned by the owner role call it.
CREATE FUNCTION truvia_uuid_v7()
    RETURNS uuid
    LANGUAGE sql
    VOLATILE
    SET search_path = public, pg_temp
AS $$
    SELECT encode(
        set_bit(
            set_bit(
                overlay(
                    uuid_send(gen_random_uuid())
                    PLACING substring(
                        int8send(floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint)
                        FROM 3
                    )
                    FROM 1 FOR 6
                ),
                52, 1
            ),
            53, 1
        ),
        'hex'
    )::uuid
$$;

-- Hard-deletes up to `batch` session aggregates whose purge_after has passed, oldest first,
-- skipping sessions another transaction holds locked. Each aggregate goes in this order with
-- deferred constraints (the sessions <-> decisions foreign keys form a cycle): outbox rows,
-- session-scoped audit events, decisions, checks, the session. Writes one content-free,
-- tenant-level (project_id NULL) retention.purged {"sessions": n} audit event per affected
-- tenant and returns the number of
-- sessions purged.
CREATE FUNCTION purge_expired_sessions(batch integer)
    RETURNS integer
    LANGUAGE plpgsql
    VOLATILE
    SECURITY DEFINER
    SET search_path = public, pg_temp
AS $$
DECLARE
    v_session_ids uuid[];
    v_tenant_ids  uuid[];
    v_project_ids uuid[];
    v_purged      integer;
BEGIN
    IF batch IS NULL OR batch < 1 THEN
        RAISE EXCEPTION 'purge_expired_sessions: batch must be at least 1'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;

    SELECT coalesce(array_agg(due.id), '{}'),
           coalesce(array_agg(due.tenant_id), '{}'),
           coalesce(array_agg(due.project_id), '{}')
      INTO v_session_ids, v_tenant_ids, v_project_ids
      FROM (
            SELECT s.id, s.tenant_id, s.project_id
              FROM public.verification_sessions AS s
             WHERE s.purge_after <= now()
             ORDER BY s.purge_after, s.id
             LIMIT batch
               FOR UPDATE SKIP LOCKED
           ) AS due;

    IF cardinality(v_session_ids) = 0 THEN
        RETURN 0;
    END IF;

    SET CONSTRAINTS ALL DEFERRED;

    DELETE FROM public.outbox_events AS o
     WHERE o.session_id = ANY (v_session_ids);

    DELETE FROM public.audit_events AS a
     USING unnest(v_session_ids, v_tenant_ids, v_project_ids)
           AS due (session_id, tenant_id, project_id)
     WHERE a.tenant_id = due.tenant_id
       AND a.project_id = due.project_id
       AND a.target_type = 'session'
       AND a.target_id = due.session_id;

    DELETE FROM public.decisions AS d
     USING unnest(v_session_ids, v_tenant_ids, v_project_ids)
           AS due (session_id, tenant_id, project_id)
     WHERE d.tenant_id = due.tenant_id
       AND d.project_id = due.project_id
       AND d.session_id = due.session_id;

    DELETE FROM public.session_checks AS c
     WHERE c.session_id = ANY (v_session_ids);

    WITH deleted AS (
        DELETE FROM public.verification_sessions AS s
         WHERE s.id = ANY (v_session_ids)
        RETURNING s.tenant_id
    ), per_tenant AS (
        SELECT d.tenant_id, count(*) AS sessions
          FROM deleted AS d
         GROUP BY d.tenant_id
    ), audited AS (
        INSERT INTO public.audit_events
               (id, tenant_id, project_id, actor_type, actor_id, action, target_type,
                target_id, request_id, metadata, occurred_at)
        SELECT public.truvia_uuid_v7(), p.tenant_id, NULL, 'system', NULL, 'retention.purged',
               'tenant', p.tenant_id, NULL, jsonb_build_object('sessions', p.sessions), now()
          FROM per_tenant AS p
    )
    SELECT coalesce(sum(p.sessions), 0)::integer
      INTO v_purged
      FROM per_tenant AS p;

    RETURN v_purged;
END
$$;

REVOKE EXECUTE ON FUNCTION auth_resolve_api_key(bytea) FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION auth_resolve_client_token(bytea) FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION truvia_uuid_v7() FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION purge_expired_sessions(integer) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION auth_resolve_api_key(bytea) TO truvia_app;
GRANT EXECUTE ON FUNCTION auth_resolve_client_token(bytea) TO truvia_app;
GRANT EXECUTE ON FUNCTION purge_expired_sessions(integer) TO truvia_app;
