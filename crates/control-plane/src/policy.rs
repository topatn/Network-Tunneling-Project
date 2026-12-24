//! Authorization policy: the central decision point for `contracts.md` §2's matrix.
//!
//! ## The rule this module implements, and why it is the right one
//!
//! `contracts.md` marks most non-allowed matrix cells with a bare "no" and names a code for
//! only two of them. The sentence immediately below the table resolves the rest:
//!
//! > Cross-owner access returns `not_found`, never `forbidden`, so identifiers are not
//! > confirmable.
//!
//! Read as a property rather than a per-cell instruction, it says something checkable:
//!
//! > **The response must not vary with the existence of a resource the caller cannot see.**
//!
//! That is what the tests in `tests/policy_unit.rs` assert, over the whole matrix, rather
//! than a list of expected answers per cell. Two consequences follow:
//!
//! * A **capability** failure — an actor class that can never perform this operation — is
//!   answered `forbidden` for any target the caller can already see is theirs. Answering
//!   `not_found` for a visible one and `forbidden` for a missing one would be the leak.
//! * A **visibility** failure — a caller reaching for a resource that belongs to someone
//!   else — is answered `not_found` for *every* resource not owned by the caller. Uniform,
//!   so nothing is confirmed.
//!
//! **The pairing that has to match is "someone else's" against "does not exist",** because
//! the data layer resolves both to the same value: scoping a query by owner makes a
//! stranger's tunnel and a nonexistent one come back identically. The caller can always tell
//! "mine" from "not mine" — that is their own data — so the two answers to *those* may
//! differ. An earlier draft of this module and of `research.md` §6a claimed they could not,
//! and a test proved it wrong.
//!
//! The ordering matters too. Visibility is decided before entitlement, so a **suspended**
//! user asking about someone else's tunnel gets `not_found` rather than `forbidden`, and
//! learns nothing about it. `data-model.md` forbids a suspended account *creating or
//! starting* tunnels; it does not forbid reading, and refusing reads would leave a suspended
//! owner unable to see or stop what they still have. So a suspended user asking about their
//! own tunnel is allowed to view, stop, revoke and list, and refused only `create` and
//! `start`.
//!
//! ## One cell the document does not settle
//!
//! "Terminate tunnel" is `no` for every actor except the admin, *including the owner*.
//! Terminate is an operator action, so a user calling it fails on capability:
//!
//! | Target | Answer |
//! |---|---|
//! | The caller's own tunnel | `forbidden` |
//! | Someone else's tunnel | `not_found` |
//! | No such tunnel | `not_found` |
//!
//! The lower two match, which is what the property requires; the caller already knew about
//! the first. **Which word the second row uses is a reading, not a quotation**, and it is
//! recorded as an ADR candidate in `research.md` §6a.
//!
//! ## Guests
//!
//! ADR-007 chose G2: a guest connects to the relay with the stock game client and has **no
//! account and no guest client**. The guest column of the matrix is therefore all "no" by
//! construction, not by policy: the control plane is not in the guest's data path at all --
//! the relay enforces the live admission set. [`Actor::Guest`] exists so the column is
//! answered explicitly rather than left to a default.

use uuid::Uuid;

use crate::db::entities::UserStatus;

/// An error code from `contracts.md` §3.
///
/// The policy returns codes rather than HTTP statuses so that the HTTP mapping stays in one
/// place; [`ErrorCode::http_status`] is that place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorCode {
    /// Missing, invalid, or expired credentials.
    Unauthenticated,
    /// Authenticated but not allowed. Also used for a suspended account.
    Forbidden,
    /// Resource absent **or not visible to the caller**. The two are indistinguishable on
    /// purpose.
    NotFound,
    /// Schema or domain validation failed.
    ValidationFailed,
    /// State conflict, e.g. starting a stopped tunnel.
    Conflict,
}

impl ErrorCode {
    /// The HTTP status `contracts.md` §3 pairs with this code.
    pub fn http_status(self) -> u16 {
        match self {
            Self::Unauthenticated => 401,
            Self::Forbidden => 403,
            Self::NotFound => 404,
            Self::ValidationFailed => 400,
            Self::Conflict => 409,
        }
    }

    /// The wire value, which is what an `ErrorResponse` carries.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unauthenticated => "unauthenticated",
            Self::Forbidden => "forbidden",
            Self::NotFound => "not_found",
            Self::ValidationFailed => "validation_failed",
            Self::Conflict => "conflict",
        }
    }
}

/// Who is making the request.
///
/// Deliberately not an enum with one variant per matrix column: the columns differ in kind,
/// not just in permission, and flattening them would hide that.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Actor {
    /// No credentials at all.
    Anonymous,
    /// A `users` row that authenticated.
    User {
        /// The caller's own id.
        id: Uuid,
        /// Account state. A suspended user is authenticated but not allowed, which is what
        /// `forbidden` means in the error model.
        status: UserStatus,
    },
    /// The separate admin identity (ADR-019). Never a role on `users`, so a user session can
    /// never carry admin capability and an admin session has no `users` row of its own.
    ///
    /// "Can never hold a tunnel" means **can never be its owner**: `tunnels.owner_id` is
    /// `NOT NULL REFERENCES users (id)`, so a tunnel always has a user owner. The matrix
    /// grants the admin `CreateTunnel` and the rest "via admin API", which is permission to
    /// act **on a user's behalf**, not to own anything. If an admin session ever appeared as
    /// a tunnel's owner, ADR-019's separation of duties would be broken and this enum would
    /// be the wrong place for it to show up first.
    Admin,
    /// A relay presenting its own credential.
    Relay {
        /// Which relay. A relay may only ever act as itself.
        id: Uuid,
    },
    /// An admitted guest. Carries the tunnel it was admitted to, though under G2 it never
    /// reaches this layer -- see the module docs.
    Guest {
        /// The tunnel whose allocation the guest is using.
        tunnel_id: Uuid,
    },
}

/// Which resource a request is about, and who owns it.
///
/// This is the whole of the caller's knowledge about the resource. The policy is not given
/// the row: it is given the answer to "is this yours", which the data layer already had to
/// establish in order to scope the query at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target<'a> {
    /// No specific resource. Creating a tunnel, or listing one's own tunnels: there is
    /// nothing whose existence could be confirmed.
    None,
    /// A resource belonging to a user. `None` means "no such resource **visible to you**" --
    /// absent and not-yours are deliberately the same value.
    UserOwned {
        /// The owner, if the resource is visible to the caller as theirs.
        owner: Option<&'a Uuid>,
    },
    /// A resource belonging to a relay.
    RelayOwned {
        /// The relay that owns it, if the caller is that relay.
        owner: Option<&'a Uuid>,
    },
}

/// What the caller is trying to do.
///
/// One variant per matrix row, except where a row's members behave differently.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operation {
    /// Create a tunnel.
    CreateTunnel,
    /// List the caller's own tunnels.
    ListTunnels,
    /// Read one tunnel.
    ViewTunnel,
    /// Move a tunnel to `active`.
    StartTunnel,
    /// Stop a tunnel the owner chose to stop.
    StopTunnel,
    /// Terminate a tunnel. An operator action: the matrix says "no" for the owner too.
    TerminateTunnel,
    /// Create an invitation against a tunnel.
    CreateInvitation,
    /// Revoke an invitation.
    RevokeInvitation,
    /// List the live admission set for a tunnel.
    ListAdmissions,
    /// Claim an invitation with a secret. Anyone may attempt this; the secret is the
    /// authority, which is why it is the one row the matrix marks "anyone with the secret".
    ClaimInvitation,
    /// Report relay health.
    ReportHealth,
    /// Report a usage interval for a tunnel on a relay.
    ReportUsage,
    /// Read a relay's state.
    FetchRelayState,
    /// Suspend a user. Admin only.
    SuspendUser,
}

impl Operation {
    /// Whether this operation names a resource, and so could confirm its existence.
    ///
    /// This is the predicate the no-leak property is stated over: a refusal of an operation
    /// that names a resource must not vary with whether that resource exists. The three that
    /// do not name one -- create, list-own, and claim-by-secret -- have no existence to leak,
    /// which is why `forbidden` is a complete and safe answer for them.
    ///
    /// Public because the tests assert the property over it, and a property only the
    /// implementation can talk about is not a property anyone is checking.
    pub fn names_a_resource(self) -> bool {
        !matches!(
            self,
            Self::CreateTunnel | Self::ListTunnels | Self::ClaimInvitation
        )
    }
}

/// The outcome of a policy decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// Permitted.
    Allow,
    /// Refused, with the code to return.
    Deny(ErrorCode),
}

impl Decision {
    /// The error code if refused, `None` if allowed.
    pub fn error(self) -> Option<ErrorCode> {
        match self {
            Self::Allow => None,
            Self::Deny(code) => Some(code),
        }
    }

    /// True when permitted.
    pub fn is_allowed(self) -> bool {
        matches!(self, Self::Allow)
    }
}

/// Decide whether `actor` may perform `operation` against `target`.
///
/// Checks run in this order, and the order is load-bearing:
///
/// 0. **A claim carries no target.** An invitation is identified by its secret, never by an
///    id, so requiring `Target::None` stops the claim route being used to probe resources.
/// 1. **Credentials**, before visibility. An anonymous caller learns the same thing whatever
///    they ask for; folding this into the dispatch lets existence leak through the choice of
///    code.
/// 2. **Visibility**, before entitlement, so a suspended account learns nothing about
///    resources that are not its own.
/// 3. **Entitlement** — a suspended account.
/// 4. **Capability**, dispatched by actor kind, so every matrix column is visible in one
///    place and a new actor variant fails to compile rather than falling through.
///
/// Step 1 exempts the claim row, and that exemption is deliberate. Under ADR-007 G2 the guest
/// has no account, so the entity presenting an invitation secret is anonymous by design;
/// refusing anonymous callers before reaching the claim row would make the route
/// unreachable, which an earlier version did and a test caught. The exemption is narrow --
/// it is the claim row only, and a claim must carry no target (step 0), so it cannot be used
/// to probe anything.
pub fn decide(actor: Actor, operation: Operation, target: Target<'_>) -> Decision {
    let claiming = matches!(operation, Operation::ClaimInvitation);

    // 0. A claim must not carry a target.
    if claiming && !matches!(target, Target::None) {
        return Decision::Deny(ErrorCode::Forbidden);
    }

    // 1. Credentials, before visibility.
    //
    //    Order matters and getting it wrong is a leak in its own right: an earlier version
    //    folded this into the dispatch below, so an anonymous caller fell through to the
    //    visibility check and got `not_found` for one target and `unauthenticated` for
    //    another -- which is precisely the oracle this module exists to prevent. A caller with
    //    no credentials learns the same thing whatever they ask for.
    //
    //    The claim row is exempt, because under ADR-007 G2 the claimant is anonymous.
    if !claiming && matches!(actor, Actor::Anonymous | Actor::Guest { .. }) {
        return Decision::Deny(ErrorCode::Unauthenticated);
    }

    // 2. Visibility, before entitlement, so a suspended account learns nothing about
    //    resources that are not its own. A claim is authorised by the secret rather than by
    //    ownership of anything, so it has no visibility to decide.
    if !claiming {
        if let Some(code) = visibility_failure(actor, target) {
            return Decision::Deny(code);
        }
    }

    // 3. Entitlement. A suspended account is authenticated but not allowed, which is exactly
    //    what `forbidden` means in the error model.
    if let Actor::User { status, .. } = actor {
        if status == UserStatus::Suspended && !suspended_user_may(operation) {
            return Decision::Deny(ErrorCode::Forbidden);
        }
    }

    // 4. Capability.
    match actor {
        // The matrix grants the admin these "via admin API". Note that permitted here is not
        // the same as owning: an admin may create a tunnel, but `tunnels.owner_id` must
        // reference a `users` row, so the tunnel is created for a user and the admin never
        // holds it. See [`Actor::Admin`].
        Actor::Admin => match operation {
            Operation::TerminateTunnel
            | Operation::SuspendUser
            | Operation::CreateTunnel
            | Operation::ListTunnels
            | Operation::ViewTunnel
            | Operation::StartTunnel
            | Operation::StopTunnel
            | Operation::CreateInvitation
            | Operation::RevokeInvitation
            | Operation::ListAdmissions => Decision::Allow,
            // An admin has no relay of its own, and the matrix marks the claim row "no" for
            // it. `forbidden` rather than `unauthenticated`: the credential is fine, the
            // capability is not.
            Operation::ReportHealth
            | Operation::ReportUsage
            | Operation::FetchRelayState
            | Operation::ClaimInvitation => Decision::Deny(ErrorCode::Forbidden),
        },

        Actor::User { .. } => match operation {
            Operation::CreateTunnel
            | Operation::ListTunnels
            | Operation::ViewTunnel
            | Operation::StartTunnel
            | Operation::StopTunnel
            | Operation::CreateInvitation
            | Operation::RevokeInvitation
            | Operation::ListAdmissions => Decision::Allow,
            // The matrix marks the claim row "anyone with the secret", so the secret decides
            // and the policy does not refuse on capability grounds. The refusal, if the
            // secret is wrong, is `invitation_invalid`, which says nothing about whether the
            // invitation exists.
            Operation::ClaimInvitation => Decision::Allow,
            // The relay row and the admin-only row: both "no" for a user.
            Operation::ReportHealth
            | Operation::ReportUsage
            | Operation::FetchRelayState
            | Operation::TerminateTunnel
            | Operation::SuspendUser => Decision::Deny(ErrorCode::Forbidden),
        },

        Actor::Relay { .. } => match operation {
            Operation::ReportHealth | Operation::ReportUsage | Operation::FetchRelayState => {
                Decision::Allow
            }
            // A relay has no tunnels and no invitations, and the matrix marks the claim row
            // "no" for it. Terminate and SuspendUser are operator actions on someone else's
            // resources.
            _ => Decision::Deny(ErrorCode::Forbidden),
        },

        // No credentials, and under ADR-007 G2 a guest has none by design. Reached only for
        // the claim row, because the credential check above returns first for everything
        // else. The second arm is unreachable in practice; stated rather than
        // `unreachable!()` because that macro is in the denied `panic` lint group.
        Actor::Anonymous | Actor::Guest { .. } => match operation {
            Operation::ClaimInvitation => Decision::Allow,
            _ => Decision::Deny(ErrorCode::Unauthenticated),
        },
    }
}

/// `not_found` when the caller cannot see the resource, `None` when visibility is not the
/// obstacle.
///
/// Two arms per target kind, and the `None` arm is the important one. `Target::UserOwned
/// { owner: None }` is **also** how a nonexistent resource resolves, because the data layer
/// cannot tell them apart any more than the policy can -- scoping the query by owner is what
/// made both come back empty. So:
///
/// * `owner: None` answers `not_found` for every authenticated actor that names a resource.
/// * `owner: Some(x)` answers `not_found` for a `User` actor when `x` is not them, and for a
///   `Relay` actor, because neither has any business with a user's resource. An `Admin` sees
///   it: the matrix says admins act "via admin API", and an admin is entitled to know a
///   resource exists.
///
/// The pair therefore returns the *same* answer for "belongs to someone else" and "does not
/// exist" for every actor except an admin, which is the property `contracts.md` requires.
/// An earlier version exempted admins from visibility altogether, which meant an admin
/// asking about a tunnel that did not exist was told it was allowed -- the same leak, aimed
/// the other way.
fn visibility_failure(actor: Actor, target: Target<'_>) -> Option<ErrorCode> {
    match target {
        Target::None => None,

        Target::UserOwned { owner } => match owner {
            // Absent, or not visible. Same answer either way, by construction.
            None => Some(ErrorCode::NotFound),
            Some(id) => match actor {
                // A relay has no tunnels.
                Actor::Relay { .. } => Some(ErrorCode::NotFound),
                // Someone else's tunnel.
                Actor::User { id: mine, .. } if mine != *id => Some(ErrorCode::NotFound),
                // Their own, or an admin's to act on.
                _ => None,
            },
        },

        Target::RelayOwned { owner } => match owner {
            // Absent, or not this relay's.
            None => Some(ErrorCode::NotFound),
            Some(id) => match actor {
                Actor::Relay { id: mine } if mine == *id => None,
                _ => Some(ErrorCode::NotFound),
            },
        },
    }
}

/// Whether a suspended account may still perform `operation`.
///
/// The rule from `data-model.md`: a suspended user cannot **create or start** tunnels or
/// refresh tokens, and their existing active tunnels are terminated on suspension. So
/// creation and starting are refused. Everything that lets an owner *inspect or clean up*
/// what they already have stays available, because refusing those would leave a suspended
/// user unable to see or stop their own tunnels -- and a control plane you cannot stop is
/// worse than one you cannot start.
///
/// `ClaimInvitation` is included because it is authorised by the secret rather than by the
/// account: whoever presents the secret is the guest, and a guest has no suspended state.
pub fn suspended_user_may(operation: Operation) -> bool {
    matches!(
        operation,
        Operation::ListTunnels
            | Operation::ViewTunnel
            | Operation::StopTunnel
            | Operation::RevokeInvitation
            | Operation::ListAdmissions
            | Operation::ClaimInvitation
    )
}

/// Shared web panel operations (`ADR-024`, `PNL-001`, `PNL-004`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PanelOperation {
    /// Register a new host agent (`POST /v1/host-agents`).
    RegisterHostAgent,
    /// Create a shared server (`POST /v1/servers`).
    CreateServer,
    /// List owned and joined servers (`GET /v1/servers`).
    ListServers,
    /// View one shared server (`GET /v1/servers/{id}`).
    ViewServer,
    /// Update or delete a shared server (`PATCH`/`DELETE /v1/servers/{id}`).
    ManageServer,
    /// Create/revoke invites or manage members (`POST`/`PATCH`/`DELETE`).
    ManageMembers,
    /// Claim a `gtt_sinv_...` invite as an authenticated friend (`ADR-007` G3).
    ClaimServerInvite,
    /// Request `start_server` on a shared server.
    RequestStartServer,
    /// Request `stop_server` on a shared server.
    RequestStopServer,
    /// Request a one-shot Tailscale node-share invite (`mint_tailscale_invite`).
    RequestTailscaleInvite,
    /// Execute operator commands (backups, safe settings, whitelist, redacted log fetch).
    OperateServer,
    /// Approve or reject a pending command (owner only).
    ApproveCommand,
    /// Poll a command's status (requester or owner).
    ViewCommand,
    /// Host-agent heartbeat / command poll / command complete.
    AgentInternal,
}

/// Target ownership and caller membership role for [`decide_panel`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PanelTarget<'a> {
    /// Collection or secret-addressed route (`RegisterHostAgent`, `CreateServer`, `ListServers`, `ClaimServerInvite`).
    None,
    /// A specific shared server. `owner: None` covers both "absent" and "not visible to caller".
    SharedServer {
        /// Server owner UUID, if visible.
        owner: Option<&'a Uuid>,
        /// Caller's active membership role if not the owner (`None` for non-members and owners).
        member_role: Option<gtt_protocol::ServerMemberRole>,
    },
    /// A command owned by `server_owner` and requested by `requested_by`.
    ServerCommand {
        /// Server owner UUID, if visible.
        server_owner: Option<&'a Uuid>,
        /// Original requester UUID, if visible.
        requested_by: Option<&'a Uuid>,
    },
    /// A host-agent resource belonging to `agent_id`.
    HostAgent {
        /// Agent UUID.
        agent_id: Option<&'a Uuid>,
    },
}

/// Authenticated actor calling a shared web panel or host-agent endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PanelActor {
    /// Unauthenticated caller.
    Anonymous,
    /// Authenticated user (`users` row).
    User {
        /// User UUID.
        id: Uuid,
        /// Account status.
        status: UserStatus,
    },
    /// Registered host PC agent (`host_agents` row).
    HostAgent {
        /// Agent UUID.
        id: Uuid,
    },
}

/// Authorize a shared web panel operation while strictly preserving the `not_found` no-leak rule:
/// non-members and absent servers always receive identical `ErrorCode::NotFound`; only callers
/// who can see the server receive `ErrorCode::Forbidden` on a capability failure.
pub fn decide_panel(
    actor: PanelActor,
    operation: PanelOperation,
    target: PanelTarget<'_>,
) -> Decision {
    if matches!(actor, PanelActor::Anonymous) {
        return Decision::Deny(ErrorCode::Unauthenticated);
    }

    // Host-agent internal routes accept only the matching host agent.
    if matches!(operation, PanelOperation::AgentInternal) {
        return match (actor, target) {
            (
                PanelActor::HostAgent { id: mine },
                PanelTarget::HostAgent {
                    agent_id: Some(target_id),
                },
            ) if mine == *target_id => Decision::Allow,
            (PanelActor::HostAgent { .. }, _) => Decision::Deny(ErrorCode::NotFound),
            _ => Decision::Deny(ErrorCode::Forbidden),
        };
    }

    let PanelActor::User { id: caller, status } = actor else {
        return Decision::Deny(ErrorCode::Forbidden);
    };

    // Visibility first (before suspended status or capability).
    let (is_owner, member_role) = match target {
        PanelTarget::None => (false, None),
        PanelTarget::SharedServer { owner, member_role } => match owner {
            None => return Decision::Deny(ErrorCode::NotFound),
            Some(owner_id) if *owner_id == caller => (true, None),
            Some(_) if member_role.is_some() => (false, member_role),
            Some(_) => return Decision::Deny(ErrorCode::NotFound),
        },
        PanelTarget::ServerCommand {
            server_owner,
            requested_by,
        } => match (server_owner, requested_by) {
            (Some(owner_id), _) if *owner_id == caller => (true, None),
            (Some(_), Some(req_id)) if *req_id == caller => (false, None),
            _ => return Decision::Deny(ErrorCode::NotFound),
        },
        PanelTarget::HostAgent { .. } => return Decision::Deny(ErrorCode::NotFound),
    };

    if status == UserStatus::Suspended
        && !matches!(
            operation,
            PanelOperation::ListServers
                | PanelOperation::ViewServer
                | PanelOperation::RequestStopServer
                | PanelOperation::ViewCommand
                | PanelOperation::ManageMembers
                | PanelOperation::ManageServer
        )
    {
        return Decision::Deny(ErrorCode::Forbidden);
    }

    match operation {
        PanelOperation::RegisterHostAgent
        | PanelOperation::CreateServer
        | PanelOperation::ListServers
        | PanelOperation::ClaimServerInvite
        | PanelOperation::ViewServer
        | PanelOperation::RequestTailscaleInvite
        | PanelOperation::ViewCommand => Decision::Allow,
        PanelOperation::ManageServer
        | PanelOperation::ManageMembers
        | PanelOperation::ApproveCommand => {
            if is_owner {
                Decision::Allow
            } else {
                Decision::Deny(ErrorCode::Forbidden)
            }
        }
        PanelOperation::RequestStartServer | PanelOperation::RequestStopServer => {
            if is_owner
                || member_role.is_some_and(gtt_protocol::ServerMemberRole::can_control_power)
            {
                Decision::Allow
            } else {
                Decision::Deny(ErrorCode::Forbidden)
            }
        }
        PanelOperation::OperateServer => {
            if is_owner || member_role.is_some_and(gtt_protocol::ServerMemberRole::can_operate) {
                Decision::Allow
            } else {
                Decision::Deny(ErrorCode::Forbidden)
            }
        }
        PanelOperation::AgentInternal => Decision::Deny(ErrorCode::Forbidden),
    }
}
