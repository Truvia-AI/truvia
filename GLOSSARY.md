# Truvia

Truvia helps businesses verify who is behind a digital interaction. A **Business backend** creates a **Verification session**, the **End user** completes its **Checks** on the **Hosted page**, **Engines** assess the **Evidence**, and Truvia applies the business's **Policy** to record an auditable **Decision** that the business retrieves server-side.

## Language

### Tenancy and parties

**Tenant**:
A customer organization using Truvia, and the outermost boundary of data isolation.
_Avoid_: account, workspace, company

**Project**:
The scope within a **Tenant** for one of its applications in one **Environment**; every **API key**, **Policy** and **Verification session** belongs to exactly one project.
_Avoid_: app, site, environment

**Environment**:
The live or test designation of a **Project**, which its **API keys** and **Verification sessions** inherit. It is unrelated to how a Truvia installation itself is deployed (development, test or production).
_Avoid_: mode, sandbox, stage

**Business backend**:
A **Tenant**'s own server, which holds its **API keys**, creates **Verification sessions** and retrieves their **Decisions**.
_Avoid_: client, frontend, integration

**End user**:
The person being verified: a user of the business who completes a **Verification session** on the **Hosted page**.
_Avoid_: customer, client, applicant

### Credentials

**API key**:
A secret server-side credential with which a **Business backend** acts on exactly one **Project**.
_Avoid_: token, API token, access key

**Client token**:
A bearer credential scoped to one **Verification session**, carried in the link to the **Hosted page** and reusable until the session's **Expiry**.
_Avoid_: session token, one-time token, link token

### Policies

**Policy**:
A **Project**'s named rules for which **Checks** a **Verification session** runs and how their results become a **Decision**.
_Avoid_: workflow, rule set, flow, configuration

**Policy version**:
One immutable, numbered set of a **Policy**'s rules; publishing a change creates the next version, and every **Verification session** is pinned to the version that was current when it was created.
_Avoid_: snapshot, revision, draft

**Review threshold**:
The **Risk score** at or above which any **Check** raises the **Outcome** to at least **Review required**.
_Avoid_: risk threshold

**Reject threshold**:
The optional **Risk score** at or above which a **Required check** makes the **Outcome** **Rejected**. It is unset by default, so risk alone never rejects unless the **Policy** opts in.
_Avoid_: risk threshold, block threshold

**Minimum assurance**:
The lowest **Assurance level** a **Policy** accepts for a **Verified** outcome.
_Avoid_: required assurance, assurance threshold

### Verification sessions

**Verification session**:
The unit of verification: one **End user**, verified for one **Sensitive action**, under one pinned **Policy version**.
_Avoid_: verification, attempt, flow, inquiry

**Sensitive action**:
The action in the business's application, such as signup, login or a payment, that a **Verification session** protects; a session authorizes at most one.
_Avoid_: event, transaction

**External reference**:
The business's opaque identifier for the **End user**, stored on a **Verification session** so the business can match the session to that user later. It is a surrogate such as an internal user id, never a name, email or other direct identifier.
_Avoid_: user id, customer id

**Return URL**:
The business's address to which the **End user** is sent back from the **Hosted page**, used exactly as stored, with nothing appended.
_Avoid_: callback URL, redirect URL, success URL

**Hosted page**:
The Truvia-hosted web page on which the **End user** carries out a **Verification session**; it never shows the **Decision** and is not a trust boundary.
_Avoid_: widget, portal, iframe

**Session status**:
The lifecycle position of a **Verification session**: created, in progress, processing (submitted and awaiting its **Decision**), completed, canceled or expired, of which the last three are terminal.
_Avoid_: outcome, result, stage

**Submission**:
The hand-over of a started **Verification session** from the **Hosted page** for assessment, after which its **Checks** run and a **Decision** is recorded.
_Avoid_: completion, finish

**Completed**:
The **Session status** of a session that has a current **Decision**; it means decided, not **Verified**.
_Avoid_: verified, done, successful

**Expiry**:
The end of a **Verification session**'s lifetime, set by its **Policy version**. A session not yet submitted by then becomes expired, and its **Client token** stops working whatever the status.
_Avoid_: timeout, purge, cancellation

### Checks and engines

**Check**:
One assessment of a given **Engine kind** that a **Policy** asks for within a **Verification session**, identified by its key in the policy. Checks the **End user** acts on appear on the **Hosted page** as steps.
_Avoid_: step, test, task, verification

**Required check**:
A **Check** that must pass for the session to be **Verified**; only required checks can cause a **Rejected** outcome or contribute to a **Decision**'s **Assurance level**.
_Avoid_: mandatory check, blocking check

**Advisory check**:
A **Check** that runs if available but is not required; it can raise the **Outcome** to **Review required** and never improves it.
_Avoid_: optional check, soft check

**Passive check**:
A **Check** whose **Evidence** is gathered passively throughout a session rather than captured in a step the **End user** performs, and which the **Hosted page** does not show.
_Avoid_: background check, silent check

**Check result**:
The normalized assessment a completed **Check** records: pass, fail or inconclusive, with an optional **Risk score** and **Confidence**, the **Assurance level** it supports, its **Signals**, and the **Provider** that produced it.
_Avoid_: verdict, score, response

**Check error**:
The reason a **Check** ended without a **Check result**: **Engine unavailable**, a timeout, invalid **Evidence**, or an engine error such as a contract violation.
_Avoid_: failure, failed check

**Engine unavailable**:
The **Check error** of a **Check** whose **Engine kind** has no **Provider** bound in the session's **Environment**, or whose provider cannot serve it.
_Avoid_: skipped, not configured, disabled

**Engine kind**:
A category of assessment that a **Check** names, such as face liveness, document, voice, media, bot and device, or challenge.
_Avoid_: verification method, engine type, provider

**Engine**:
A pluggable assessor for one **Engine kind**, implemented by a **Provider**.
_Avoid_: detector, model, verifier

**Provider**:
The implementation behind an **Engine**, such as Truvia's own inference service or an adapter for a third-party service.
_Avoid_: vendor, engine, detector

**Provider binding**:
The choice of which **Provider** serves an **Engine kind** in an **Environment**, together with that provider's settings and credentials; it never lives in a **Policy**.
_Avoid_: integration, connector

**Detector**:
An analysis implementation for one **Engine kind** hosted inside Truvia's own inference service, the **Provider** that runs it.
_Avoid_: engine, model

### Evidence and signals

**Evidence**:
A captured artifact submitted for a **Check**, such as an image, video, audio recording, document file, device telemetry or challenge response. It is always passed by reference and never embedded in results.
_Avoid_: media, upload, attachment, proof

**Signal**:
A graded observation an **Engine** attaches to a **Check result**, naming a condition from a closed catalog with a severity and optional **Confidence**; never proof on its own.
_Avoid_: flag, indicator, finding, alert

**Risk score**:
A **Check**'s graded estimate of risk, from 0 to 1; a **Decision** reports the highest one among its checks.
_Avoid_: fraud score, probability, confidence

**Risk level**:
The fixed platform band (low, medium, high or critical) into which a **Risk score** falls.
_Avoid_: risk tier, severity, rating

**Confidence**:
An **Engine**'s self-reported certainty, from 0 to 1, in a **Check result** or **Signal**.
_Avoid_: accuracy, probability, assurance

**Assurance level**:
The strength of a positive verification's claim about the person: none (no claim), low (an interactive human was present), substantial (a single live person or a genuine identity document) or high (a live person bound to a genuine identity document).
_Avoid_: confidence, trust level, trust score

**Assurance ceiling**:
The highest **Assurance level** a given **Engine kind** can support; an assessment that claims more is a contract violation.
_Avoid_: assurance cap

### Decisions

**Decision**:
The immutable evaluation of a **Verification session**'s **Checks** under its **Policy version**: an **Outcome**, the highest **Risk score** with its **Risk level**, the achieved **Assurance level**, and **Reasons**.
_Avoid_: result, verdict, response

**Outcome**:
The conclusion of a **Decision**: **Rejected**, **Unable to verify**, **Review required** or **Verified**, in that order of severity. Unqualified, "outcome" always means this, never a **Check result**'s pass, fail or inconclusive.
_Avoid_: status, result, verdict

**Verified**:
The only **Outcome** on which a business may allow the **Sensitive action**: every **Required check** passed, nothing raised the outcome, and the **Assurance level** met the **Minimum assurance**.
_Avoid_: approved, passed, success

**Rejected**:
The **Outcome** in which the **Policy** turned a **Required check**'s result into a refusal; only required checks can cause it.
_Avoid_: denied, failed, fraudulent

**Review required**:
The **Outcome** for a session that needs a person's judgment; the only outcome a **Reviewer** may later supersede.
_Avoid_: pending, flagged

**Unable to verify**:
The **Outcome** in which a **Required check** could not produce a usable **Check result**, for example because it never ran or ended with a **Check error**.
_Avoid_: error, failed, unknown, inconclusive

**Reason**:
A code on a **Decision** that explains one contribution to its **Outcome**, naming the **Check** involved when there is one; the first reason explains the outcome.
_Avoid_: cause, error, signal

**Evaluator**:
The versioned, deterministic rules that turn a **Policy version** and the state of each **Check** into a **Decision**; every decision records the evaluator version that produced it.
_Avoid_: policy engine, decision engine, rules engine

**Supersession**:
The replacement of a **Review required** **Decision** by a later **Reviewer** decision, appended alongside the original rather than editing it.
_Avoid_: override, amendment, edit

**Human review**:
The decision-level judgment of a **Review required** session by a **Reviewer**; it is not an **Engine kind** and runs no **Check**.
_Avoid_: manual review, review engine, review check, manual verification

**Reviewer**:
A dashboard user from the **Tenant**'s staff, or an external review service, who performs **Human review**.
_Avoid_: moderator, analyst, operator

### Records and privacy

**Audit event**:
An append-only record that a significant action happened, naming the actor, action, target and time with nothing but Truvia identifiers, codes and counts.
_Avoid_: log entry, activity, history

**Event**:
A notice that a **Verification session** reached a notable point, such as becoming **Completed**, canceled or expired, carrying only identifiers and its **Session status** so that the receiver fetches the **Decision** itself.
_Avoid_: webhook, notification, callback

**Retention period**:
The number of days after a **Verification session**'s **Expiry** for which its data is kept before **Purge**, set by its **Policy version**.
_Avoid_: TTL, session lifetime

**Purge**:
The permanent deletion of a **Verification session** together with its **Checks**, **Decisions**, **Events** and session **Audit events**, once its **Retention period** has passed or after its **Redaction**.
_Avoid_: archive, soft delete, expiry, cleanup

**Redaction**:
The erasure of one **Verification session** on the **Tenant**'s instruction, typically for a data-subject request: it is canceled if still active, disappears from every read at once, and is removed at the next **Purge**.
_Avoid_: masking, anonymization, cancellation
