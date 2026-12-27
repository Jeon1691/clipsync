// Copyright the ClipSync contributors.
// SPDX-License-Identifier: MIT
use std::future::Future;
use std::time::Duration;

use base64::Engine as _;
use clipsync_protocol::Timestamp;
use tracing::{info, warn};

#[cfg(test)]
use clipsync_crypto::finish_pairing;
use clipsync_crypto::{
    answer_kem, confirm_mac, finish_hybrid_pairing, initial_epoch_key, open, seal,
    short_authentication_string, spake2_commitment, start_pairing_a, start_pairing_b,
    verify_confirm_mac, verify_spake2_commitment, DeviceIdentity, PairingRole, SasProtection,
    SAS_DIGITS,
};
use clipsync_protocol::{
    ClientRole, ControlMessage, CreatePairingRequest, CreatePairingResponse,
    DeviceBindPlain as BindPlain, DeviceId, DeviceRole, JoinPairingRequest, JoinPairingResponse,
    PairingSessionId, PROTOCOL_VERSION,
};
use clipsync_storage::{AppConfig, LocalStore, PeerRecord, RoomRecord};
use clipsync_transport::{join_ws, Incoming, RelayConnection};

use crate::untrusted_text::{
    is_plain_identifier, sanitize_untrusted, MAX_PEER_NAME_COLUMNS, MAX_RELAY_MESSAGE_COLUMNS,
};
use crate::{current_os, device_name, http_client, relay_redirect_error, CoreError};

/// Advisory error code sent to the relay when the local user rejects the SAS.
/// The relay aborts the pairing session on any client `Error` frame.
const SAS_REJECTED_CODE: &str = "sas_rejected";
/// How long a rejecting client keeps reading after queueing its `Error` and
/// `Close` frames. The transport stops forwarding, and drops queued frames,
/// once nobody reads incoming frames, so a late peer frame could otherwise
/// cancel the abort notice. Two queued frames flush in milliseconds on a live
/// socket; the bound keeps a stuck relay from holding the caller.
const SAS_REJECT_FLUSH: Duration = Duration::from_secs(2);
/// `mac` of the `key_confirm` a device sends right before its `sas_rejected`
/// `Error`. The relay forwards `key_confirm` to the peer but not `Error`, so
/// this existing frame is the only way to tell a peer that already confirmed
/// to stop waiting. An empty MAC never verifies: a pre-SAS peer fails key
/// confirmation at once, and an updated peer treats any second `key_confirm`
/// as this notice.
const SAS_ABORT_NOTICE_MAC: &str = "";

/// How long the creator waits, after the joiner is announced, for the
/// joiner's commitment before it sends its own SPAKE2 message without one.
/// An updated joiner sends the commitment right after its `Hello`, in the
/// same relay task that announces it, so it trails `peer_joined` by one
/// relay round trip; five seconds covers a slow mobile uplink. Only a relay
/// that drops the unknown frame (one that predates it) or withholds it
/// makes the creator wait this long. An older joiner sends its SPAKE2
/// message instead, which ends the wait at once.
pub const COMMITMENT_WAIT: Duration = Duration::from_secs(5);
/// Error code sent when the joiner's SPAKE2 message does not open its
/// commitment. The relay aborts the pairing session on any client `Error`.
const COMMITMENT_MISMATCH_CODE: &str = "commitment_mismatch";
/// Error code sent when `pairing.require_commitment` refuses a pairing that
/// would run without the commitment round.
const COMMITMENT_REQUIRED_CODE: &str = "commitment_required";

/// Whether a pairing may run without the commitment round.
///
/// Against a malicious relay, `Require` protects on the creator, which
/// checks the commitment itself. A joiner cannot verify the creator's
/// acknowledgement, which the relay can forge, but an updated joiner's own
/// half is protected by its order in any mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CommitmentPolicy {
    /// Use the round when both sides support it, else fall back and show
    /// the reduced protection on the confirmation screen.
    Prefer,
    /// `pairing.require_commitment`: abort instead of falling back.
    Require,
    /// Require both the commitment and an ML-KEM contribution.
    RequireHybrid,
}

impl CommitmentPolicy {
    async fn check_commitment(
        self,
        protection: SasProtection,
        conn: &mut RelayConnection,
    ) -> Result<(), CoreError> {
        match (self, protection) {
            (Self::RequireHybrid, SasProtection::Uncommitted) => Err(refuse_classical(conn).await),
            (Self::Require, SasProtection::Uncommitted) => Err(refuse_uncommitted(conn).await),
            _ => Ok(()),
        }
    }

    fn from_config(cfg: &AppConfig) -> Self {
        if cfg.pairing.require_pqc {
            Self::RequireHybrid
        } else if cfg.pairing.require_commitment {
            Self::Require
        } else {
            Self::Prefer
        }
    }
}

/// Relay-supplied text made safe to print: it ends up in error messages on
/// a terminal, possibly right after a verification code.
pub(crate) fn relay_text(raw: &str) -> String {
    sanitize_untrusted(raw, MAX_RELAY_MESSAGE_COLUMNS)
}

/// Digits in a pairing code: the relay draws codes uniformly from 000000 to
/// 999999 (`alloc_code` in the relay's state module).
const PAIRING_CODE_DIGITS: usize = 6;

/// Error for a relay-supplied value that is printed or stored but does not
/// have the expected form, such as a room ID carrying terminal escapes.
fn malformed(what: &str) -> CoreError {
    CoreError::Pairing(format!(
        "the relay sent a malformed {what}; nothing was stored"
    ))
}

/// Decode a create or join response. The protocol types refuse a room or
/// device ID that breaks the wire rule (`clipsync_protocol::validate_id`)
/// while decoding, so that failure, like any other bad body, is reported as
/// a malformed response instead of a bare decoding error. The decoder's own
/// message is left out: it may quote relay-chosen text.
async fn decode_pairing_response<T: serde::de::DeserializeOwned>(
    resp: reqwest::Response,
) -> Result<T, CoreError> {
    let body = resp.bytes().await?;
    serde_json::from_slice(&body).map_err(|_| malformed("pairing response"))
}

/// Check the values of a create or join response that the CLI prints and
/// the store keeps before anything is shown or stored. Decoding already
/// enforces the ID rule; this re-check covers IDs built unchecked (`From`).
fn check_relay_ids(
    room_id: &clipsync_protocol::RoomId,
    peer: Option<&DeviceId>,
) -> Result<(), CoreError> {
    if !is_plain_identifier(room_id.as_str()) {
        return Err(malformed("room ID"));
    }
    if peer.is_some_and(|peer| !is_plain_identifier(peer.as_str())) {
        return Err(malformed("device ID"));
    }
    Ok(())
}

/// A pairing code is exactly [`PAIRING_CODE_DIGITS`] ASCII digits.
fn is_pairing_code(code: &str) -> bool {
    code.len() == PAIRING_CODE_DIGITS && code.bytes().all(|byte| byte.is_ascii_digit())
}

/// What the local user must compare with the other device before a pairing
/// is committed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SasCheck {
    /// Short authentication string. Both devices show the same value only if
    /// they ran SPAKE2 with each other.
    pub sas: String,
    pub peer_device_id: DeviceId,
    /// Name the relay reported for the peer before SPAKE2 started (a later,
    /// different announcement aborts the pairing). It is not authenticated
    /// and is shown for context only; the SAS is what proves the peer's
    /// identity. Control, bidi, blank and invisible characters arrive escaped
    /// and the width is bounded (see [`crate::sanitize_untrusted`]), but show
    /// it apart from the SAS anyway.
    pub peer_device_name: String,
    /// Whether this device ran the commitment round. Show it with the code:
    /// a match is trustworthy only when both devices show
    /// [`SasProtection::Committed`]. A relay that downgraded either device
    /// can search for messages that make the codes match, so one device's
    /// mode says nothing about the other's.
    pub protection: SasProtection,
}

impl SasCheck {
    /// Compare with the value a user read from the other device, ignoring the
    /// spaces or dashes used to group digits on screen.
    pub fn matches(&self, shown_on_other_device: &str) -> bool {
        parse_sas(shown_on_other_device).is_some_and(|entered| entered == self.sas)
    }

    /// Digits grouped for reading aloud, such as `482 913`.
    pub fn display(&self) -> String {
        display_sas(&self.sas)
    }

    /// One line for the confirmation screen that states the protection.
    pub fn protection_notice(&self) -> &'static str {
        protection_notice(self.protection)
    }
}

/// Wire and file name of a [`SasProtection`] (CLI JSON events, the
/// background pairing file).
pub fn protection_name(protection: SasProtection) -> &'static str {
    match protection {
        SasProtection::Committed => "committed",
        SasProtection::Uncommitted => "uncommitted",
    }
}

/// Inverse of [`protection_name`]. Anything else, including a missing
/// value, reads as the weaker mode so a screen never overstates protection.
pub fn parse_protection(name: Option<&str>) -> SasProtection {
    match name {
        Some("committed") => SasProtection::Committed,
        _ => SasProtection::Uncommitted,
    }
}

/// What the confirmation screen says about a [`SasProtection`].
pub fn protection_notice(protection: SasProtection) -> &'static str {
    match protection {
        SasProtection::Committed => {
            "protection: full on this device (trust matching codes only if the other device also shows protection: full)"
        }
        SasProtection::Uncommitted => {
            "protection: REDUCED (the other device or the relay does not support the commitment round, so a malicious relay can search for matching codes; trust a match only on a relay you trust, or set pairing.require_commitment)"
        }
    }
}

/// Keep only the digits of user-entered SAS text.
pub fn normalize_sas(raw: &str) -> String {
    raw.chars().filter(char::is_ascii_digit).collect()
}

/// Characters a user may type between digit groups, as [`display_sas`]
/// shows them or as they are commonly read aloud.
const SAS_GROUP_SEPARATORS: [char; 2] = [' ', '-'];

/// Parse user-entered SAS text: exactly [`SAS_DIGITS`] digits, optionally
/// grouped with spaces or dashes. Anything else, such as "yes" or a code
/// with stray letters, is not a code and returns `None`.
pub fn parse_sas(raw: &str) -> Option<String> {
    let digits: String = raw
        .trim()
        .chars()
        .filter(|c| !SAS_GROUP_SEPARATORS.contains(c))
        .collect();
    let complete = digits.len() == SAS_DIGITS as usize;
    (complete && digits.bytes().all(|byte| byte.is_ascii_digit())).then_some(digits)
}

/// Group SAS digits in threes for display. Grouping is presentation only;
/// [`SasCheck::matches`] ignores it.
pub fn display_sas(sas: &str) -> String {
    // Three-digit groups keep a six-digit value readable without looking like
    // the ungrouped pairing code.
    const SAS_DISPLAY_GROUP: usize = 3;
    let digits: Vec<char> = sas.chars().collect();
    digits
        .chunks(SAS_DISPLAY_GROUP)
        .map(|group| group.iter().collect::<String>())
        .collect::<Vec<_>>()
        .join(" ")
}

/// The local user's answer to a [`SasCheck`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SasDecision {
    /// The other device shows the same SAS: send our binding and store the room.
    Confirmed,
    /// The values differ, or the user cancelled: abort and store nothing.
    Rejected,
}

pub struct RoomOffer {
    pub pairing_code: String,
    pub room_id: clipsync_protocol::RoomId,
    pub expires_at: Timestamp,
}

pub struct PendingCreate {
    pub offer: RoomOffer,
    conn: RelayConnection,
    session_id: PairingSessionId,
    password: String,
    commitment: CommitmentPolicy,
}

impl PendingCreate {
    /// Wait for a joiner, then ask `confirm` to compare the SAS before
    /// anything is sent to the peer or stored locally.
    pub async fn wait<C, F>(
        self,
        store: &LocalStore,
        identity: &DeviceIdentity,
        confirm: C,
    ) -> Result<(), CoreError>
    where
        C: FnOnce(SasCheck) -> F + Send,
        F: Future<Output = SasDecision> + Send,
    {
        run_pairing(
            store,
            identity,
            self.conn,
            PairingRole::A,
            &self.password,
            self.session_id,
            identity.device_id.clone(),
            DeviceId::from(""),
            None,
            self.offer.room_id.clone(),
            DeviceRole::Owner,
            self.commitment,
            confirm,
        )
        .await
    }
}

pub async fn begin_create_room(
    identity: &DeviceIdentity,
    cfg: &AppConfig,
    ttl_secs: u64,
) -> Result<PendingCreate, CoreError> {
    let session_id = PairingSessionId::new();
    let req = CreatePairingRequest {
        pairing_session_id: session_id.clone(),
        device_id: identity.device_id.clone(),
        device_name: device_name(),
        os: current_os().into(),
        protocol_version: PROTOCOL_VERSION,
        ttl_secs: Some(ttl_secs),
    };
    let security = clipsync_transport::check_relay_url(&cfg.relay_url)?;
    let url = format!("{}/v1/pairing/create", cfg.relay_url.trim_end_matches('/'));
    let resp = http_client(security)?
        .post(&url)
        .json(&req)
        .send()
        .await
        .map_err(|e| {
            CoreError::Message(format!(
                "relay create {url}: {}",
                crate::error::format_error(&e)
            ))
        })?;
    if let Some(error) = relay_redirect_error(&resp) {
        return Err(CoreError::Pairing(format!("relay create {url}: {error}")));
    }
    if !resp.status().is_success() {
        let body = relay_text(&resp.text().await.unwrap_or_default());
        return Err(CoreError::Pairing(format!("create failed: {body}")));
    }
    let created: CreatePairingResponse = decode_pairing_response(resp).await?;
    // The code and room ID are printed and the room ID is stored.
    if !is_pairing_code(&created.pairing_code) {
        return Err(malformed("pairing code"));
    }
    check_relay_ids(&created.room_id, None)?;
    let offer = RoomOffer {
        pairing_code: created.pairing_code.clone(),
        room_id: created.room_id.clone(),
        expires_at: created.expires_at,
    };
    let ws = join_ws(&cfg.relay_url, &created.ws_path);
    let conn = connect_relay_ws(&ws).await?;
    conn.send_control(ControlMessage::Hello {
        protocol_version: PROTOCOL_VERSION,
        device_id: identity.device_id.clone(),
        device_name: device_name(),
        os: current_os().into(),
        role: ClientRole::PairingA,
        room_id: Some(created.room_id.clone()),
        token: created.pairing_token.clone(),
        pairing_session_id: Some(session_id.clone()),
    })
    .await?;
    Ok(PendingCreate {
        offer,
        conn,
        session_id,
        password: created.pairing_code,
        commitment: CommitmentPolicy::from_config(cfg),
    })
}

pub async fn create_room<C, F>(
    store: &LocalStore,
    identity: &DeviceIdentity,
    cfg: &AppConfig,
    ttl_secs: u64,
    confirm: C,
) -> Result<RoomOffer, CoreError>
where
    C: FnOnce(SasCheck) -> F + Send,
    F: Future<Output = SasDecision> + Send,
{
    let pending = begin_create_room(identity, cfg, ttl_secs).await?;
    let offer = RoomOffer {
        pairing_code: pending.offer.pairing_code.clone(),
        room_id: pending.offer.room_id.clone(),
        expires_at: pending.offer.expires_at,
    };
    pending.wait(store, identity, confirm).await?;
    Ok(offer)
}

pub async fn join_room<C, F>(
    store: &LocalStore,
    identity: &DeviceIdentity,
    cfg: &AppConfig,
    code: &str,
    confirm: C,
) -> Result<RoomRecord, CoreError>
where
    C: FnOnce(SasCheck) -> F + Send,
    F: Future<Output = SasDecision> + Send,
{
    let req = JoinPairingRequest {
        pairing_code: code.to_string(),
        device_id: identity.device_id.clone(),
        device_name: device_name(),
        os: current_os().into(),
        protocol_version: PROTOCOL_VERSION,
    };
    let security = clipsync_transport::check_relay_url(&cfg.relay_url)?;
    let url = format!("{}/v1/pairing/join", cfg.relay_url.trim_end_matches('/'));
    let resp = http_client(security)?
        .post(&url)
        .json(&req)
        .send()
        .await
        .map_err(|e| {
            CoreError::Message(format!(
                "relay join {url}: {}",
                crate::error::format_error(&e)
            ))
        })?;
    if let Some(error) = relay_redirect_error(&resp) {
        return Err(CoreError::Pairing(format!("relay join {url}: {error}")));
    }
    if !resp.status().is_success() {
        let throttled = resp.status() == reqwest::StatusCode::TOO_MANY_REQUESTS;
        let body = resp.text().await.unwrap_or_default();
        if body.contains("code_invalid") || body.contains("code_expired") {
            return Err(CoreError::Pairing(
                "unknown or expired pairing code; on the other device run `clipsync room create` again".into(),
            ));
        }
        if throttled || body.contains("too_many_attempts") {
            return Err(CoreError::Pairing(
                "the relay is limiting pairing attempts; wait a few minutes, then run `clipsync room create` again on the other device and retry with the new code".into(),
            ));
        }
        let body = relay_text(&body);
        return Err(CoreError::Pairing(format!("join failed: {body}")));
    }
    let joined: JoinPairingResponse = decode_pairing_response(resp).await?;
    check_relay_ids(&joined.room_id, Some(&joined.peer.device_id))?;
    let ws = join_ws(&cfg.relay_url, &joined.ws_path);
    let conn = connect_relay_ws(&ws).await?;
    conn.send_control(ControlMessage::Hello {
        protocol_version: PROTOCOL_VERSION,
        device_id: identity.device_id.clone(),
        device_name: device_name(),
        os: current_os().into(),
        role: ClientRole::PairingB,
        room_id: Some(joined.room_id.clone()),
        token: joined.pairing_token.clone(),
        pairing_session_id: Some(joined.pairing_session_id.clone()),
    })
    .await?;
    run_pairing(
        store,
        identity,
        conn,
        PairingRole::B,
        code,
        joined.pairing_session_id,
        joined.peer.device_id.clone(),
        identity.device_id.clone(),
        Some(joined.peer.device_name.clone()),
        joined.room_id,
        DeviceRole::Member,
        CommitmentPolicy::from_config(cfg),
        confirm,
    )
    .await?;
    store.current_room().map_err(Into::into)
}

#[expect(
    clippy::too_many_arguments,
    reason = "Keep explicit borrows of the existing pairing session state; reviewed in docs/compiler-warnings.md."
)]
async fn run_pairing<C, F>(
    store: &LocalStore,
    identity: &DeviceIdentity,
    mut conn: RelayConnection,
    role: PairingRole,
    password: &str,
    session_id: PairingSessionId,
    device_a: DeviceId,
    device_b: DeviceId,
    peer_name: Option<String>,
    room_id: clipsync_protocol::RoomId,
    our_role: DeviceRole,
    policy: CommitmentPolicy,
    confirm: C,
) -> Result<(), CoreError>
where
    C: FnOnce(SasCheck) -> F + Send,
    F: Future<Output = SasDecision> + Send,
{
    // The overall deadline also bounds how long the user may take to compare.
    let timeout = tokio::time::sleep(Duration::from_secs(clipsync_protocol::PAIRING_TTL_SECS + 5));
    tokio::pin!(timeout);

    let peer_id = match role {
        PairingRole::A => None,
        PairingRole::B => Some(device_a.clone()),
    };
    let mut progress = PairingProgress::new(peer_id, peer_name, confirm);
    let input = PairingInput {
        store,
        identity,
        role,
        password,
        session_id,
        device_a,
        device_b,
        room_id,
        our_role,
        policy,
    };
    loop {
        let wake = next_wake(
            timeout.as_mut(),
            &mut progress.decision,
            &mut conn.incoming,
            &mut progress.commitment_wait,
        )
        .await;
        // Advance exactly one wake at a time. Keep confirmation and binding
        // before persistence; no phase runs in a separate task.
        progress.apply_wake(wake, &input, &mut conn).await?;
        if !progress.prepare_creator(&input, &mut conn).await? {
            continue;
        }
        progress.start_spake(&input, &mut conn).await?;
        progress.reveal_joiner(&input, &mut conn).await?;
        progress.derive_keys(&input, &mut conn).await?;
        progress.verify_and_bind(&input, &mut conn).await?;
        if progress.persist_if_complete(&input, &mut conn).await? {
            return Ok(());
        }
    }
}

struct PairingInput<'a> {
    store: &'a LocalStore,
    identity: &'a DeviceIdentity,
    role: PairingRole,
    password: &'a str,
    session_id: PairingSessionId,
    device_a: DeviceId,
    device_b: DeviceId,
    room_id: clipsync_protocol::RoomId,
    our_role: DeviceRole,
    policy: CommitmentPolicy,
}

struct PairingProgress<C, F> {
    peer_id: Option<DeviceId>,
    peer_name: Option<String>,
    spake_started: bool,
    state: Option<clipsync_crypto::PairingState>,
    keys: Option<clipsync_crypto::PairingKeys>,
    inbound_spake: Option<Vec<u8>>,
    peer_commitment: Option<Vec<u8>>,
    peer_after_commitment: bool,
    peer_kem_key: Option<String>,
    kem_offer: Option<clipsync_crypto::KemOffer>,
    kem_response: Option<String>,
    contribution: Option<clipsync_crypto::KemContribution>,
    hybrid_pairing: bool,
    protection: Option<SasProtection>,
    our_message: Option<Vec<u8>>,
    revealed: bool,
    commitment_wait: Option<std::pin::Pin<Box<tokio::time::Sleep>>>,
    commitment_wait_over: bool,
    peer_confirm: Option<Vec<u8>>,
    peer_bind: Option<(String, String)>,
    complete: Option<ControlMessage>,
    our_bind_sent: bool,
    confirm_sent: bool,
    confirm: Option<C>,
    decision: Option<std::pin::Pin<Box<F>>>,
    sas_confirmed: bool,
}

impl<C, F> PairingProgress<C, F> {
    fn new(peer_id: Option<DeviceId>, peer_name: Option<String>, confirm: C) -> Self {
        Self {
            peer_id,
            peer_name,
            spake_started: false,
            state: None,
            keys: None,
            inbound_spake: None,
            peer_commitment: None,
            peer_after_commitment: false,
            peer_kem_key: None,
            kem_offer: None,
            kem_response: None,
            contribution: None,
            hybrid_pairing: false,
            protection: None,
            our_message: None,
            revealed: false,
            commitment_wait: None,
            commitment_wait_over: false,
            peer_confirm: None,
            peer_bind: None,
            complete: None,
            our_bind_sent: false,
            confirm_sent: false,
            confirm: Some(confirm),
            decision: None,
            sas_confirmed: false,
        }
    }
}

impl<C, F> PairingProgress<C, F>
where
    C: FnOnce(SasCheck) -> F + Send,
    F: Future<Output = SasDecision> + Send,
{
    async fn apply_wake(
        &mut self,
        wake: Wake,
        input: &PairingInput<'_>,
        conn: &mut RelayConnection,
    ) -> Result<(), CoreError> {
        match wake {
            Wake::Timeout => return Err(CoreError::Timeout),
            Wake::CommitmentWaitOver => self.commitment_wait_over = true,
            Wake::Decision(SasDecision::Rejected) => {
                return Err(reject_sas(conn, &input.session_id).await);
            }
            Wake::Decision(_) => self.sas_confirmed = true,
            Wake::Frame(Some(incoming)) => self.handle_frame(*incoming, input, conn).await?,
            Wake::Frame(None) => {
                return Err(CoreError::Pairing("relay closed during pairing".into()))
            }
        }
        Ok(())
    }

    async fn handle_frame(
        &mut self,
        incoming: Incoming,
        input: &PairingInput<'_>,
        conn: &mut RelayConnection,
    ) -> Result<(), CoreError> {
        match incoming {
            Incoming::Control(ControlMessage::HelloOk { .. }) => {}
            Incoming::Control(ControlMessage::PeerJoined { device }) => {
                self.pin_peer(device, &input.room_id, conn).await?;
            }
            Incoming::Control(ControlMessage::Spake2Commit {
                commitment,
                ml_kem_768_key,
                ..
            }) => {
                // Only a commitment that arrives before the creator's
                // own message can bind the joiner; a late or repeated
                // one changes nothing, and the joiner never gets one.
                if input.role == PairingRole::A
                    && !self.spake_started
                    && self.peer_commitment.is_none()
                {
                    self.peer_commitment = Some(b64_decode(&commitment)?);
                    self.peer_kem_key = ml_kem_768_key;
                }
            }
            Incoming::Control(ControlMessage::Spake2Msg {
                message,
                after_commitment,
                ml_kem_768_ciphertext,
                ..
            }) => {
                if ml_kem_768_ciphertext.is_some()
                    && (input.role != PairingRole::B || !after_commitment)
                {
                    return Err(malformed("unexpected ML-KEM-768 response"));
                }
                if self.inbound_spake.is_some() {
                    return Err(malformed("duplicate SPAKE2 message"));
                }
                self.kem_response = ml_kem_768_ciphertext;
                self.inbound_spake = Some(b64_decode(&message)?);
                self.peer_after_commitment = after_commitment;
            }
            Incoming::Control(ControlMessage::KeyConfirm { mac, .. }) => {
                if self.peer_confirm.is_some() {
                    // The peer's user rejected the SAS (see
                    // `SAS_ABORT_NOTICE_MAC`); nothing is stored here
                    // before our commit, which needs its binding.
                    return Err(CoreError::Pairing(
                        "the other device rejected the verification code; nothing was stored"
                            .into(),
                    ));
                }
                self.peer_confirm = Some(b64_decode(&mac)?);
            }
            Incoming::Control(ControlMessage::DeviceBind {
                nonce, ciphertext, ..
            }) => {
                self.peer_bind = Some((nonce, ciphertext));
            }
            Incoming::Control(msg @ ControlMessage::PairingComplete { .. }) => {
                self.complete = Some(msg);
            }
            Incoming::Control(ControlMessage::Error { code, message }) => {
                let (code, message) = (relay_text(&code), relay_text(&message));
                if self.our_bind_sent {
                    // The relay drops the session when the other device
                    // rejects, so our binding is refused afterwards.
                    return Err(CoreError::Pairing(format!(
                        "the other device rejected the verification code or the pairing expired; nothing was stored ({code}: {message})"
                    )));
                }
                return Err(CoreError::Pairing(format!("{code}: {message}")));
            }
            Incoming::Pong | Incoming::Binary(_) => {}
            Incoming::Control(_) => {}
        }
        Ok(())
    }

    async fn pin_peer(
        &mut self,
        device: clipsync_protocol::PeerInfo,
        room_id: &clipsync_protocol::RoomId,
        conn: &mut RelayConnection,
    ) -> Result<(), CoreError> {
        match &self.peer_id {
            // The creator learns the joiner here, and SPAKE2
            // starts right after: pin the identity and name
            // now. A relay running both SPAKE2 sessions may
            // already know the joiner's code and pick a name
            // that spells it; the quoted, labelled,
            // width-bounded name line is what keeps that from
            // passing for the code line.
            None => {
                check_relay_ids(room_id, Some(&device.device_id))?;
                self.peer_id = Some(device.device_id);
                self.peer_name = Some(device.device_name);
            }
            // A repeated announcement changes nothing: the
            // honest relay re-sends it when a pairing
            // connection re-registers.
            Some(pinned)
                if *pinned == device.device_id
                    && self.peer_name.as_deref() == Some(device.device_name.as_str()) => {}
            // A relay running both SPAKE2 sessions knows both
            // codes by now and could pick a name that forges
            // a code line. The honest relay never changes the
            // announced device.
            Some(_) => {
                let _ = conn
                    .send_control(ControlMessage::Error {
                        code: "pairing_failed".into(),
                        message: "peer identity changed during pairing".into(),
                    })
                    .await;
                conn.close().await;
                return Err(CoreError::Pairing(
                    "the relay changed the other device's identity during pairing; nothing was stored".into(),
                ));
            }
        }
        Ok(())
    }

    async fn prepare_creator(
        &mut self,
        input: &PairingInput<'_>,
        conn: &mut RelayConnection,
    ) -> Result<bool, CoreError> {
        if input.role == PairingRole::A && self.peer_id.is_none() {
            return Ok(false);
        }

        if input.role == PairingRole::A && !self.spake_started {
            // Wait for the joiner's commitment. An older joiner sends its
            // SPAKE2 message instead; an older relay drops the commitment,
            // which `COMMITMENT_WAIT` bounds.
            let decided = if self.peer_commitment.is_some() {
                SasProtection::Committed
            } else if self.inbound_spake.is_some() || self.commitment_wait_over {
                SasProtection::Uncommitted
            } else {
                if self.commitment_wait.is_none() {
                    self.commitment_wait = Some(Box::pin(tokio::time::sleep(COMMITMENT_WAIT)));
                }
                return Ok(false);
            };
            self.commitment_wait = None;
            input.policy.check_commitment(decided, conn).await?;
            self.protection = Some(decided);
        }
        Ok(true)
    }

    async fn start_spake(
        &mut self,
        input: &PairingInput<'_>,
        conn: &mut RelayConnection,
    ) -> Result<(), CoreError> {
        if !self.spake_started {
            let (id_a, id_b) = match input.role {
                PairingRole::A => (
                    input.identity.device_id.clone(),
                    self.peer_id.clone().ok_or_else(|| {
                        CoreError::Pairing("missing joiner input.identity".into())
                    })?,
                ),
                PairingRole::B => (input.device_a.clone(), input.device_b.clone()),
            };
            let st = match input.role {
                PairingRole::A => {
                    start_pairing_a(input.password, input.session_id.clone(), id_a, id_b)?
                }
                PairingRole::B => {
                    start_pairing_b(input.password, input.session_id.clone(), id_a, id_b)?
                }
            };
            match input.role {
                PairingRole::A => {
                    let mut ml_kem_768_ciphertext = None;
                    if let Some(key) = self.peer_kem_key.take() {
                        let (response, contribution) = answer_kem(&b64_decode(&key)?)?;
                        self.contribution = Some(contribution);
                        ml_kem_768_ciphertext = Some(b64_encode(&response));
                    } else if input.policy == CommitmentPolicy::RequireHybrid {
                        return Err(refuse_classical(conn).await);
                    }
                    conn.send_control(ControlMessage::Spake2Msg {
                        ml_kem_768_ciphertext,
                        pairing_session_id: input.session_id.clone(),
                        message: b64_encode(&st.outbound),
                        after_commitment: self.protection == Some(SasProtection::Committed),
                    })
                    .await?;
                }
                // The joiner commits first and keeps its message back.
                PairingRole::B => {
                    let (offer, key) = clipsync_crypto::KemOffer::generate();
                    self.kem_offer = Some(offer);
                    conn.send_control(ControlMessage::Spake2Commit {
                        ml_kem_768_key: Some(b64_encode(&key)),
                        pairing_session_id: input.session_id.clone(),
                        commitment: b64_encode(&spake2_commitment(&st)?),
                    })
                    .await?;
                    self.our_message = Some(st.outbound.clone());
                }
            }
            self.state = Some(st);
            self.spake_started = true;
        }
        Ok(())
    }

    async fn reveal_joiner(
        &mut self,
        input: &PairingInput<'_>,
        conn: &mut RelayConnection,
    ) -> Result<(), CoreError> {
        // The joiner reveals its message only after the creator's arrived,
        // so a relay has to fix what it sends us before it learns it.
        if input.role == PairingRole::B && !self.revealed && self.inbound_spake.is_some() {
            let decided = if self.peer_after_commitment {
                SasProtection::Committed
            } else {
                SasProtection::Uncommitted
            };
            input.policy.check_commitment(decided, conn).await?;
            let offer = self
                .kem_offer
                .take()
                .ok_or_else(|| malformed("missing ML-KEM-768 offer"))?;
            if let Some(response) = self.kem_response.take() {
                self.contribution = Some(offer.finish(&b64_decode(&response)?)?);
            } else if input.policy == CommitmentPolicy::RequireHybrid {
                return Err(refuse_classical(conn).await);
            }
            self.protection = Some(decided);
            conn.send_control(ControlMessage::Spake2Msg {
                ml_kem_768_ciphertext: None,
                pairing_session_id: input.session_id.clone(),
                message: b64_encode(self.our_message.as_deref().unwrap_or_default()),
                after_commitment: false,
            })
            .await?;
            self.revealed = true;
        }
        Ok(())
    }

    async fn derive_keys(
        &mut self,
        input: &PairingInput<'_>,
        conn: &mut RelayConnection,
    ) -> Result<(), CoreError> {
        if self.keys.is_none() && self.inbound_spake.is_some() {
            if let (Some(st), Some(inbound)) = (self.state.take(), self.inbound_spake.clone()) {
                if let (PairingRole::A, Some(committed)) = (input.role, &self.peer_commitment) {
                    if verify_spake2_commitment(&st, committed, &inbound).is_err() {
                        abort_pairing(
                            conn,
                            COMMITMENT_MISMATCH_CODE,
                            "SPAKE2 message does not open its commitment",
                        )
                        .await;
                        return Err(CoreError::Pairing(
                            "the other device's SPAKE2 message does not match the commitment it sent first; nothing was stored".into(),
                        ));
                    }
                }
                self.hybrid_pairing = self.contribution.is_some();
                match finish_hybrid_pairing(st, &inbound, self.contribution.take()) {
                    Ok(k) => self.keys = Some(k),
                    Err(e) => {
                        let _ = conn
                            .send_control(ControlMessage::Error {
                                code: "pairing_failed".into(),
                                message: e.to_string(),
                            })
                            .await;
                        return Err(CoreError::Pairing(e.to_string()));
                    }
                }
            }
        }
        Ok(())
    }

    async fn verify_and_bind(
        &mut self,
        input: &PairingInput<'_>,
        conn: &mut RelayConnection,
    ) -> Result<(), CoreError> {
        if let Some(k) = &self.keys {
            if !self.confirm_sent {
                conn.send_control(ControlMessage::KeyConfirm {
                    pairing_session_id: input.session_id.clone(),
                    mac: b64_encode(&confirm_mac(k, input.role)),
                })
                .await?;
                self.confirm_sent = true;
            }
            if let Some(mac) = &self.peer_confirm {
                let peer_role = match input.role {
                    PairingRole::A => PairingRole::B,
                    PairingRole::B => PairingRole::A,
                };
                if let Err(e) = verify_confirm_mac(k, peer_role, mac) {
                    let _ = conn
                        .send_control(ControlMessage::Error {
                            code: "confirm_failed".into(),
                            message: "key confirmation failed".into(),
                        })
                        .await;
                    return Err(CoreError::Pairing(e.to_string()));
                }
                if let Some(ask) = self.confirm.take() {
                    let protection = self
                        .protection
                        .ok_or_else(|| CoreError::Pairing("missing SAS protection mode".into()))?;
                    let check = SasCheck {
                        sas: short_authentication_string(k, protection),
                        peer_device_id: self
                            .peer_id
                            .clone()
                            .ok_or_else(|| CoreError::Pairing("missing peer identity".into()))?,
                        // Shown next to the SAS: make relay escapes inert.
                        peer_device_name: sanitize_untrusted(
                            self.peer_name.as_deref().unwrap_or_default(),
                            MAX_PEER_NAME_COLUMNS,
                        ),
                        protection,
                    };
                    self.decision = Some(Box::pin(ask(check)));
                }
                if self.sas_confirmed && !self.our_bind_sent {
                    let epoch_key = initial_epoch_key(&k.room_root_key)?;
                    let plain = BindPlain {
                        supports_ml_kem_768: true,
                        device_id: input.identity.device_id.clone(),
                        static_public: hex::encode(input.identity.public_bytes()),
                        device_name: device_name(),
                        os: current_os().into(),
                        fingerprint: input.identity.fingerprint(),
                        epoch: 1,
                        epoch_key: hex::encode(epoch_key),
                        role: input.our_role,
                    };
                    let pt = serde_json::to_vec(&plain)?;
                    let nonce = device_bind_nonce(&k.pairing_wrap_key, input.role)?;
                    let ct = seal(
                        &k.pairing_wrap_key,
                        &nonce,
                        input.session_id.as_str().as_bytes(),
                        &pt,
                    )?;
                    conn.send_control(ControlMessage::DeviceBind {
                        pairing_session_id: input.session_id.clone(),
                        nonce: hex::encode(nonce),
                        ciphertext: hex::encode(ct),
                    })
                    .await?;
                    self.our_bind_sent = true;
                }
            }
        }
        Ok(())
    }

    async fn persist_if_complete(
        &mut self,
        input: &PairingInput<'_>,
        conn: &mut RelayConnection,
    ) -> Result<bool, CoreError> {
        // Commit only after the local user confirmed the SAS and our binding
        // went out; until then a peer binding just waits in `peer_bind`.
        if !self.our_bind_sent {
            return Ok(false);
        }
        if let (Some(k), Some((nonce_hex, ct_hex))) = (&self.keys, self.peer_bind.clone()) {
            let nonce_bytes =
                hex::decode(&nonce_hex).map_err(|e| CoreError::Pairing(e.to_string()))?;
            if nonce_bytes.len() != 12 {
                return Err(CoreError::Pairing("bad bind nonce".into()));
            }
            let mut nonce = [0u8; 12];
            nonce.copy_from_slice(&nonce_bytes);
            let ct = hex::decode(ct_hex).map_err(|e| CoreError::Pairing(e.to_string()))?;
            let pt = open(
                &k.pairing_wrap_key,
                &nonce,
                input.session_id.as_str().as_bytes(),
                &ct,
            )?;
            let bind: BindPlain = serde_json::from_slice(&pt)?;
            // Unlike relay-visible negotiation fields, this capability is
            // authenticated by the pairing wrap key. Check before any write.
            if bind.supports_ml_kem_768 != self.hybrid_pairing {
                return Err(CoreError::Pairing(
                    "ML-KEM-768 negotiation mismatch; update the relay and pair again; nothing was stored".into(),
                ));
            }
            let key_room = input.room_id.clone();
            if let Some(ControlMessage::PairingComplete {
                room_id,
                epoch,
                device_token,
                role,
            }) = self.complete.clone()
            {
                // The keys are stored under the room this pairing announced;
                // a different room in the completion would be printed and
                // stored without them.
                if room_id != key_room {
                    return Err(malformed("room ID in the pairing completion"));
                }
                let peer = PeerRecord {
                    device_id: bind.device_id.clone(),
                    device_name: bind.device_name.clone(),
                    os: bind.os.clone(),
                    role: bind.role,
                    public_key_hex: bind.static_public.clone(),
                    fingerprint: bind.fingerprint.clone(),
                };
                let room = RoomRecord {
                    hybrid_pairing: self.hybrid_pairing,
                    room_id: room_id.clone(),
                    epoch,
                    role,
                    created_at: Timestamp::now(),
                    device_token,
                    peers: vec![peer],
                };
                let room_store = input.store.clone();
                // Keep the keys' ZeroizeOnDrop ownership in the blocking worker.
                // Filesystem durability and platform keychains must not stall
                // the runtime that services the pairing socket and watchdog.
                let key_material = k.clone();
                tokio::task::spawn_blocking(move || {
                    // Capture the whole zeroizing owner, not its Copy key field.
                    let keys = key_material;
                    let epoch_key = initial_epoch_key(&keys.room_root_key)?;
                    room_store.save_room_keys(
                        &key_room,
                        &hex::encode(keys.room_root_key),
                        &hex::encode(epoch_key),
                    )?;
                    room_store.upsert_room(room)?;
                    let mut cfg = room_store.load_config()?;
                    cfg.sync.enabled = true;
                    cfg.sync.auto_start = true;
                    cfg.sync.direction = clipsync_protocol::SyncDirection::Both;
                    room_store.save_config(&cfg)?;
                    Ok::<(), CoreError>(())
                })
                .await
                .map_err(|error| {
                    CoreError::Pairing(format!("room persistence task failed: {error}"))
                })??;
                info!(room = %room_id, "pairing complete");
                conn.close().await;
                return Ok(true);
            }
        }
        Ok(false)
    }
}

async fn reject_sas(conn: &mut RelayConnection, session_id: &PairingSessionId) -> CoreError {
    // Nothing has been sent to the peer or stored yet. Tell a
    // peer that may already have confirmed, then abort.
    let _ = conn
        .send_control(ControlMessage::KeyConfirm {
            pairing_session_id: session_id.clone(),
            mac: SAS_ABORT_NOTICE_MAC.into(),
        })
        .await;
    let _ = conn
        .send_control(ControlMessage::Error {
            code: SAS_REJECTED_CODE.into(),
            message: "verification code rejected".into(),
        })
        .await;
    conn.close().await;
    // Keep the receiver alive until the transport has sent
    // both frames and closed (`recv` then yields `None`).
    let _ = tokio::time::timeout(SAS_REJECT_FLUSH, async {
        while conn.incoming.recv().await.is_some() {}
    })
    .await;
    CoreError::Pairing("verification code rejected; nothing was stored".into())
}

/// What ended one wait of the pairing loop in [`run_pairing`].
enum Wake {
    /// The overall pairing deadline passed.
    Timeout,
    /// The local user answered the SAS comparison.
    Decision(SasDecision),
    /// A relay frame, or `None` once the relay closed the connection. Boxed
    /// so the other wakes stay small; a pairing sees only a few frames.
    Frame(Option<Box<Incoming>>),
    /// [`COMMITMENT_WAIT`] ran out without a commitment.
    CommitmentWaitOver,
}

/// Wait for the next event of the pairing loop. A finished `decision` or
/// `commitment_wait` is cleared, so it is never polled again.
///
/// When several are ready at once, which happens after the process stalled,
/// the arms are polled in a fixed order rather than at random:
///
/// 1. The overall deadline, so frames arriving without pause cannot keep the
///    pairing open past it.
/// 2. The user's answer, so those frames cannot delay it either.
/// 3. Relay frames already in the queue.
/// 4. [`COMMITMENT_WAIT`] last. After a stall past the wait, a commitment the
///    transport already queued is taken instead of falling back to reduced
///    protection. Taking it late is sound: the creator still sends its own
///    message only after it holds the commitment. Frames the transport has
///    not queued yet can still lose to the wait; that is the bound working.
async fn next_wake<F>(
    timeout: std::pin::Pin<&mut tokio::time::Sleep>,
    decision: &mut Option<std::pin::Pin<Box<F>>>,
    incoming: &mut tokio::sync::mpsc::Receiver<Incoming>,
    commitment_wait: &mut Option<std::pin::Pin<Box<tokio::time::Sleep>>>,
) -> Wake
where
    F: Future<Output = SasDecision>,
{
    let wake = tokio::select! {
        biased;
        _ = timeout => Wake::Timeout,
        verdict = async {
            match decision.as_mut() {
                Some(pending) => pending.await,
                None => std::future::pending().await,
            }
        }, if decision.is_some() => Wake::Decision(verdict),
        frame = incoming.recv() => Wake::Frame(frame.map(Box::new)),
        _ = async {
            match commitment_wait.as_mut() {
                Some(wait) => wait.await,
                None => std::future::pending().await,
            }
        }, if commitment_wait.is_some() => Wake::CommitmentWaitOver,
    };
    match wake {
        Wake::Decision(_) => *decision = None,
        Wake::CommitmentWaitOver => *commitment_wait = None,
        Wake::Timeout | Wake::Frame(_) => {}
    }
    wake
}

/// Send `error` so the relay drops the pairing session, close, and keep
/// reading until the transport has flushed both (see [`SAS_REJECT_FLUSH`]):
/// dropping the connection at once can discard the queued `error`.
async fn abort_pairing(conn: &mut RelayConnection, code: &str, message: &str) {
    let _ = conn
        .send_control(ControlMessage::Error {
            code: code.into(),
            message: message.into(),
        })
        .await;
    conn.close().await;
    let _ = tokio::time::timeout(SAS_REJECT_FLUSH, async {
        while conn.incoming.recv().await.is_some() {}
    })
    .await;
}

async fn refuse_classical(conn: &mut RelayConnection) -> CoreError {
    abort_pairing(conn, "pqc_required", "ML-KEM-768 required").await;
    CoreError::Pairing("pairing.require_pqc requires ML-KEM-768; update both devices and the relay; nothing was stored".into())
}

/// Abort a pairing that would run without the commitment round while
/// `pairing.require_commitment` is set. Nothing has been sent that commits
/// anything, and nothing is stored.
async fn refuse_uncommitted(conn: &mut RelayConnection) -> CoreError {
    abort_pairing(
        conn,
        COMMITMENT_REQUIRED_CODE,
        "pairing requires the commitment round",
    )
    .await;
    CoreError::Pairing(
        "the other device or the relay does not support the commitment round, and pairing.require_commitment is set; nothing was stored".into(),
    )
}

fn device_bind_nonce(
    key: &[u8; clipsync_crypto::KEY_LEN],
    role: PairingRole,
) -> clipsync_crypto::Result<[u8; 12]> {
    // Reserve 0 and 1; legacy v1 peers use index 1 for both pairing roles.
    let index = match role {
        PairingRole::A => 2,
        PairingRole::B => 3,
    };
    clipsync_crypto::derive_nonce(key, index)
}

async fn connect_relay_ws(ws: &str) -> Result<RelayConnection, CoreError> {
    match RelayConnection::connect(ws).await {
        Ok(conn) => Ok(conn),
        // A policy refusal will not change on retry; keep its usage exit code.
        Err(clipsync_transport::TransportError::RelayUrl(e)) => Err(e.into()),
        Err(e) => {
            tracing::warn!(error = %e, %ws, "websocket connect failed; retrying");
            tokio::time::sleep(Duration::from_millis(250)).await;
            RelayConnection::connect(ws).await.map_err(|e| {
                CoreError::Message(format!(
                    "websocket {ws}: {}",
                    crate::error::format_error(&e)
                ))
            })
        }
    }
}

pub fn leave_room(store: &LocalStore) -> Result<(), CoreError> {
    match store.leave_current()? {
        Some(room) => {
            info!(room = %room.room_id, "left room");
            Ok(())
        }
        None => {
            warn!("no current room");
            Ok(())
        }
    }
}

fn b64_encode(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn b64_decode(s: &str) -> Result<Vec<u8>, CoreError> {
    base64::engine::general_purpose::STANDARD
        .decode(s)
        .map_err(|e| CoreError::Pairing(e.to_string()))
}

/// Test-only pair of confirmers that compare SAS values the way two users
/// would: each side shows its value to the other and confirms only on a match.
#[cfg(test)]
pub(crate) type SasPeerConfirm =
    Box<dyn FnOnce(SasCheck) -> std::pin::Pin<Box<dyn Future<Output = SasDecision> + Send>> + Send>;

#[cfg(test)]
pub(crate) fn sas_comparison() -> (SasPeerConfirm, SasPeerConfirm) {
    fn side(
        mine: tokio::sync::oneshot::Sender<String>,
        theirs: tokio::sync::oneshot::Receiver<String>,
    ) -> SasPeerConfirm {
        Box::new(move |check: SasCheck| {
            Box::pin(async move {
                let _ = mine.send(check.sas.clone());
                match theirs.await {
                    Ok(other) if check.matches(&other) => SasDecision::Confirmed,
                    _ => SasDecision::Rejected,
                }
            })
        })
    }
    let (creator_tx, creator_rx) = tokio::sync::oneshot::channel();
    let (joiner_tx, joiner_rx) = tokio::sync::oneshot::channel();
    (side(creator_tx, joiner_rx), side(joiner_tx, creator_rx))
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;
    use clipsync_crypto::{derive_nonce, PairingKeys, PairingState, SPAKE2_COMMITMENT_LEN};

    /// Real-clock budget for a scripted relay that answers immediately.
    const SCRIPT_DEADLINE: Duration = Duration::from_secs(8);

    /// A random pairing code per test process, so no test depends on a fixed
    /// secret value.
    static TEST_CODE: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
        // Six decimal digits, the relay's pairing-code format.
        const PAIRING_CODE_SPACE: u32 = 1_000_000;
        format!("{:06}", rand::random_range(0..PAIRING_CODE_SPACE))
    });

    async fn accept(_: SasCheck) -> SasDecision {
        SasDecision::Confirmed
    }

    /// Name a hostile relay reports for the joiner: it clears the line,
    /// returns the cursor, prints a fake code and reverses the text after it.
    const HOSTILE_PEER_NAME: &str =
        "Pixel\u{1b}[2K\r\u{9b}1Averification code: 000 000\u{202e}\u{2066}\u{200f}";
    /// Error text a hostile relay sends to overwrite the screen.
    const HOSTILE_RELAY_MESSAGE: &str = "unknown pairing session\u{1b}[1A\r\u{8}\u{202d}paired";

    /// True when `text` can move the cursor, overwrite or reorder what a
    /// terminal or text view shows.
    fn can_rewrite_display(text: &str) -> bool {
        text.chars().any(|c| {
            c.is_control() || matches!(c, '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
    }

    fn secret_files(store: &LocalStore) -> Vec<std::path::PathBuf> {
        std::fs::read_dir(&store.paths.data_dir)
            .map(|entries| {
                entries
                    .map(|entry| entry.unwrap().path())
                    .filter(|path| path.extension().is_some_and(|ext| ext == "secret"))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Open a store in `directory`.
    ///
    /// Its credentials never reach the OS keychain: this crate's test builds
    /// enable `clipsync-storage/test-isolated-keychain`, so every secret stays
    /// in its private file, as on Linux. The keychain mirror is a call into a
    /// system daemon whose latency no test controls; on a loaded macOS runner
    /// it stalled a committed pairing past its budget (F135).
    fn open_store(directory: &tempfile::TempDir) -> LocalStore {
        LocalStore::open_from(crate::AppPaths::from_root(directory.path().into())).unwrap()
    }

    /// What the scripted joiner does once both key confirmations passed.
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Joiner {
        /// Wait for our binding, then bind and complete.
        BindsAfterUs,
        /// Bind at once like a pre-SAS peer, with an early completion.
        BindsFirst,
        /// Wait for our binding, then reject its own SAS prompt.
        RejectsAfterUs,
        /// Wait for our binding, then refuse it the way the relay does once
        /// the session was aborted (a lost or pre-notice rejection).
        RelayRefusesUs,
        /// After the client's key confirmation, when a relay running both
        /// SPAKE2 sessions knows both codes, re-announce the joiner under a
        /// name that forges a code line (and, with `new_id`, another device
        /// ID), then confirm and bind like [`Joiner::BindsAfterUs`].
        RenamesBeforeConfirm { new_id: bool },
    }

    /// Send without failing the script when the client already hung up.
    async fn try_send(socket: &mut axum::extract::ws::WebSocket, message: ControlMessage) {
        let _ = socket
            .send(axum::extract::ws::Message::Text(
                message.encode().unwrap().into(),
            ))
            .await;
    }

    /// The reviewer's forged name: ideographic spaces (two columns each)
    /// pad an 80-column line until the forged code starts the next line.
    fn forged_code_name(sas: &str) -> String {
        const PADDING: usize = 33;
        format!(
            "{}verification code: {}",
            "\u{3000}".repeat(PADDING),
            display_sas(sas)
        )
    }

    /// The joiner's commitment to `message` under `state`'s bindings, which
    /// lets a script commit to bytes other than its own SPAKE2 message.
    fn commitment_for(
        state: &clipsync_crypto::PairingState,
        message: &[u8],
    ) -> [u8; SPAKE2_COMMITMENT_LEN] {
        let mut shadow = start_pairing_b(
            &TEST_CODE,
            state.session_id.clone(),
            state.device_a.clone(),
            state.device_b.clone(),
        )
        .unwrap();
        shadow.outbound = message.to_vec();
        spake2_commitment(&shadow).unwrap()
    }

    /// How the scripted joiner's SPAKE2 message reaches the client.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum JoinerWire {
        /// An updated joiner: commit, wait for the creator's message, reveal.
        Committing,
        /// A joiner that predates the commitment round (protocol v1 with or
        /// without the SAS): its SPAKE2 message goes out at once.
        Legacy,
        /// An updated joiner behind a relay that predates the round and drops
        /// the commitment as an unknown frame.
        BehindOldRelay,
        /// [`JoinerWire::Committing`], but the commitment arrives only after
        /// the script checked that the creator sent nothing without it.
        CommitsLate,
        /// A relay that commits to one message and then reveals another.
        WrongOpening,
        /// The creator acknowledged the commitment, but the relay stripped the
        /// flag on the way to this (honest) joiner, which therefore derives
        /// the uncommitted SAS.
        AckStripped,
        /// Relay removed the KEM offer, but cannot change the encrypted binding.
        KemStripped,
    }

    impl JoinerWire {
        fn commits(self) -> bool {
            !matches!(self, JoinerWire::Legacy | JoinerWire::BehindOldRelay)
        }
    }

    /// Read the next control frame, waiting long enough for a creator that
    /// sits out [`COMMITMENT_WAIT`].
    async fn receive_after_commitment_wait(
        socket: &mut axum::extract::ws::WebSocket,
    ) -> ControlMessage {
        tokio::time::timeout(COMMITMENT_WAIT * 2, async {
            loop {
                let frame = socket.recv().await;
                let Some(Ok(frame)) = frame else {
                    panic!("client closed before sending SPAKE2: {frame:?}");
                };
                let axum::extract::ws::Message::Text(text) = frame else {
                    continue;
                };
                match ControlMessage::decode(&text).unwrap() {
                    ControlMessage::Ping { ts } => {
                        crate::test_relay::send(socket, ControlMessage::Pong { ts }).await;
                    }
                    message => return message,
                }
            }
        })
        .await
        .expect("client never sent SPAKE2")
    }

    /// Scripted relay plus honest, updated joiner (role B) sharing
    /// [`TEST_CODE`]. See [`scripted_joiner`].
    async fn honest_joiner(
        local: DeviceId,
        sid: PairingSessionId,
        room: clipsync_protocol::RoomId,
        script: Joiner,
        script_deadline: Duration,
    ) -> (
        crate::test_relay::Server,
        tokio::sync::oneshot::Receiver<String>,
        tokio::sync::oneshot::Receiver<Vec<ControlMessage>>,
        tokio::sync::oneshot::Sender<()>,
    ) {
        scripted_joiner(
            local,
            sid,
            room,
            script,
            JoinerWire::Committing,
            script_deadline,
        )
        .await
    }

    async fn send_joiner_opening(
        socket: &mut axum::extract::ws::WebSocket,
        wire: JoinerWire,
        sid: &PairingSessionId,
        peer: &DeviceId,
        state: &PairingState,
        reveal: &ControlMessage,
    ) {
        use crate::test_relay::{receive, send};

        if wire == JoinerWire::CommitsLate {
            assert!(
                tokio::time::timeout(EARLY_FRAME_PROBE, receive(socket))
                    .await
                    .is_err(),
                "the creator sent a frame before it held the joiner's commitment"
            );
        }
        match wire {
            JoinerWire::Legacy => send(socket, reveal.clone()).await,
            JoinerWire::BehindOldRelay => {}
            _ => {
                let committed = if wire == JoinerWire::WrongOpening {
                    let other = start_pairing_b(
                        &TEST_CODE,
                        sid.clone(),
                        state.device_a.clone(),
                        peer.clone(),
                    )
                    .unwrap();
                    commitment_for(state, &other.outbound)
                } else {
                    spake2_commitment(state).unwrap()
                };
                send(
                    socket,
                    ControlMessage::Spake2Commit {
                        ml_kem_768_key: None,
                        pairing_session_id: sid.clone(),
                        commitment: b64_encode(&committed),
                    },
                )
                .await;
            }
        }
    }

    async fn receive_after_joiner_confirm(
        socket: &mut axum::extract::ws::WebSocket,
    ) -> Vec<ControlMessage> {
        use crate::test_relay::send;

        // No receive deadline here: the timeout test pauses the clock
        // while the client waits for an answer that never comes.
        let mut after_confirm = Vec::new();
        while let Some(Ok(frame)) = socket.recv().await {
            let axum::extract::ws::Message::Text(text) = frame else {
                continue;
            };
            match ControlMessage::decode(&text).unwrap() {
                ControlMessage::Ping { ts } => {
                    send(socket, ControlMessage::Pong { ts }).await;
                }
                message => {
                    let last = matches!(
                        message,
                        ControlMessage::DeviceBind { .. } | ControlMessage::Error { .. }
                    );
                    after_confirm.push(message);
                    if last {
                        break;
                    }
                }
            }
        }
        after_confirm
    }

    /// Scripted relay plus honest joiner (role B) sharing [`TEST_CODE`],
    /// whose SPAKE2 message travels as `wire` says. It checks that the client
    /// acknowledges a commitment exactly when it received one, reports the
    /// SAS it derived in that mode, then follows `script`. Returns the frames
    /// the client sent after key confirmation, up to its binding or `Error`.
    async fn scripted_joiner(
        local: DeviceId,
        sid: PairingSessionId,
        room: clipsync_protocol::RoomId,
        script: Joiner,
        wire: JoinerWire,
        script_deadline: Duration,
    ) -> (
        crate::test_relay::Server,
        tokio::sync::oneshot::Receiver<String>,
        tokio::sync::oneshot::Receiver<Vec<ControlMessage>>,
        tokio::sync::oneshot::Sender<()>,
    ) {
        use crate::test_relay::{receive, send, Server};
        let (sas_tx, sas_rx) = tokio::sync::oneshot::channel();
        let (frame_tx, frame_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release) = tokio::sync::oneshot::channel::<()>();
        let peer = DeviceId::from("sas-peer-remote");
        let server = Server::websocket_with_deadline(
            axum::Router::new(),
            script_deadline,
            move |mut socket| async move {
                send(
                    &mut socket,
                    ControlMessage::PeerJoined {
                        device: clipsync_protocol::PeerInfo {
                            device_id: peer.clone(),
                            device_name: HOSTILE_PEER_NAME.into(),
                            os: "android".into(),
                            role: DeviceRole::Member,
                            online: true,
                        },
                    },
                )
                .await;
                let state = start_pairing_b(&TEST_CODE, sid.clone(), local, peer.clone()).unwrap();
                let reveal = ControlMessage::Spake2Msg {
                    ml_kem_768_ciphertext: None,
                    pairing_session_id: sid.clone(),
                    message: b64_encode(&state.outbound),
                    after_commitment: false,
                };
                send_joiner_opening(&mut socket, wire, &sid, &peer, &state, &reveal).await;
                // A client that refuses the pairing here answers with an
                // `Error`; hand it to the test instead of SPAKE2.
                let answer = receive_after_commitment_wait(&mut socket).await;
                let ControlMessage::Spake2Msg {
                    message,
                    after_commitment,
                    ..
                } = answer
                else {
                    // No SAS was derived; let a waiting test see that.
                    drop(sas_tx);
                    let _ = frame_tx.send(vec![answer]);
                    let _ = release.await;
                    return;
                };
                assert_eq!(
                    after_commitment,
                    wire.commits(),
                    "{wire:?}: the creator's acknowledgement must match the commitment it got"
                );
                let protection = if after_commitment && wire != JoinerWire::AckStripped {
                    SasProtection::Committed
                } else {
                    SasProtection::Uncommitted
                };
                let keys = finish_pairing(state, &b64_decode(&message).unwrap()).unwrap();
                let _ = sas_tx.send(short_authentication_string(&keys, protection));
                if wire != JoinerWire::Legacy {
                    send(&mut socket, reveal).await;
                }
                let confirm = receive(&mut socket).await;
                let ControlMessage::KeyConfirm { mac, .. } = confirm else {
                    let _ = frame_tx.send(vec![confirm]);
                    let _ = release.await;
                    return;
                };
                verify_confirm_mac(&keys, PairingRole::A, &b64_decode(&mac).unwrap()).unwrap();
                if let Joiner::RenamesBeforeConfirm { new_id } = script {
                    try_send(
                        &mut socket,
                        ControlMessage::PeerJoined {
                            device: clipsync_protocol::PeerInfo {
                                device_id: if new_id {
                                    DeviceId::from("sas-peer-renamed")
                                } else {
                                    peer.clone()
                                },
                                device_name: forged_code_name(&short_authentication_string(
                                    &keys, protection,
                                )),
                                os: "android".into(),
                                role: DeviceRole::Member,
                                online: true,
                            },
                        },
                    )
                    .await;
                }
                try_send(
                    &mut socket,
                    ControlMessage::KeyConfirm {
                        pairing_session_id: sid.clone(),
                        mac: b64_encode(&confirm_mac(&keys, PairingRole::B)),
                    },
                )
                .await;
                let bind = {
                    let plain = BindPlain {
                        supports_ml_kem_768: wire == JoinerWire::KemStripped,
                        device_id: peer.clone(),
                        static_public: hex::encode([7; 32]),
                        device_name: "Pixel of the joiner".into(),
                        os: "android".into(),
                        fingerprint: "fixture fingerprint".into(),
                        epoch: 1,
                        epoch_key: hex::encode(initial_epoch_key(&keys.room_root_key).unwrap()),
                        role: DeviceRole::Member,
                    };
                    let nonce = device_bind_nonce(&keys.pairing_wrap_key, PairingRole::B).unwrap();
                    ControlMessage::DeviceBind {
                        pairing_session_id: sid.clone(),
                        nonce: hex::encode(nonce),
                        ciphertext: hex::encode(
                            seal(
                                &keys.pairing_wrap_key,
                                &nonce,
                                sid.as_str().as_bytes(),
                                &serde_json::to_vec(&plain).unwrap(),
                            )
                            .unwrap(),
                        ),
                    }
                };
                let complete = ControlMessage::PairingComplete {
                    room_id: room,
                    epoch: 1,
                    device_token: "synthetic-device-token".into(),
                    role: DeviceRole::Owner,
                };
                if script == Joiner::BindsFirst {
                    // A pre-SAS peer binds immediately; a hostile relay may also
                    // announce completion early. Neither may commit the pairing.
                    send(&mut socket, bind.clone()).await;
                    send(&mut socket, complete.clone()).await;
                }
                let after_confirm = receive_after_joiner_confirm(&mut socket).await;
                let bound = matches!(
                    after_confirm.last(),
                    Some(ControlMessage::DeviceBind { .. })
                );
                let _ = frame_tx.send(after_confirm);
                if bound {
                    match script {
                        Joiner::BindsAfterUs | Joiner::RenamesBeforeConfirm { .. } => {
                            send(&mut socket, bind).await;
                            send(&mut socket, complete).await;
                        }
                        Joiner::RejectsAfterUs => {
                            // The relay forwards this notice but not the
                            // joiner's following `Error`.
                            send(
                                &mut socket,
                                ControlMessage::KeyConfirm {
                                    pairing_session_id: sid.clone(),
                                    mac: SAS_ABORT_NOTICE_MAC.into(),
                                },
                            )
                            .await;
                        }
                        Joiner::RelayRefusesUs => {
                            send(
                                &mut socket,
                                ControlMessage::Error {
                                    code: "pairing_failed".into(),
                                    message: HOSTILE_RELAY_MESSAGE.into(),
                                },
                            )
                            .await;
                        }
                        Joiner::BindsFirst => {}
                    }
                }
                let _ = release.await;
            },
        )
        .await;
        (server, sas_rx, frame_rx, release_tx)
    }

    #[tokio::test]
    async fn pairing_commits_only_after_the_user_confirms_a_matching_sas() {
        for script in [Joiner::BindsAfterUs, Joiner::BindsFirst] {
            let directory = tempfile::TempDir::new().unwrap();
            let store = open_store(&directory);
            let identity = DeviceIdentity::from_bytes("sas-confirm-local".into(), [36; 32]);
            let sid = PairingSessionId::new();
            let room = clipsync_protocol::RoomId::new();
            let (mut server, peer_sas, mut frame, release) = honest_joiner(
                identity.device_id.clone(),
                sid.clone(),
                room.clone(),
                script,
                SCRIPT_DEADLINE,
            )
            .await;
            let connection = RelayConnection::connect(&join_ws(&server.url, "/v1/ws"))
                .await
                .unwrap();
            let (shown_tx, shown) = tokio::sync::oneshot::channel();
            let (answer, answered) = tokio::sync::oneshot::channel();
            let pairing = run_pairing(
                &store,
                &identity,
                connection,
                PairingRole::A,
                &TEST_CODE,
                sid,
                identity.device_id.clone(),
                DeviceId::new(),
                None,
                room.clone(),
                DeviceRole::Owner,
                CommitmentPolicy::Prefer,
                move |check: SasCheck| async move {
                    shown_tx.send(check).unwrap();
                    answered.await.unwrap()
                },
            );
            let driver = async {
                let check = tokio::time::timeout(Duration::from_secs(5), shown)
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(check.sas, peer_sas.await.unwrap(), "honest peers agree");
                assert!(check.matches(&check.display()));
                assert_eq!(check.peer_device_id, DeviceId::from("sas-peer-remote"));
                // The relay-reported name is shown next to the code, so it
                // arrives inert: escapes visible, nothing that moves the cursor.
                assert!(
                    !can_rewrite_display(&check.peer_device_name),
                    "{:?}",
                    check.peer_device_name
                );
                assert!(check.peer_device_name.starts_with("Pixel"));
                assert!(check.peer_device_name.contains("\\u{1b}"));
                // While the user is still comparing, nothing is bound or stored.
                assert!(
                    tokio::time::timeout(Duration::from_millis(200), &mut frame)
                        .await
                        .is_err(),
                    "DeviceBind sent before SAS confirmation"
                );
                assert!(store.load_state().unwrap().rooms.is_empty());
                assert!(secret_files(&store).is_empty());
                answer.send(SasDecision::Confirmed).unwrap();
            };
            // The relay script shares this deadline, so a pairing cannot
            // usefully outlive it.
            let (result, ()) =
                tokio::time::timeout(SCRIPT_DEADLINE, async { tokio::join!(pairing, driver) })
                    .await
                    .unwrap();
            result.unwrap();
            assert!(matches!(
                frame.await.unwrap().as_slice(),
                [ControlMessage::DeviceBind { .. }]
            ));
            let _ = release.send(());
            server.finish().await;
            let stored = store.current_room().unwrap();
            assert_eq!(stored.room_id, room);
            assert_eq!(stored.peers[0].device_id, DeviceId::from("sas-peer-remote"));
            assert!(store.load_epoch_key(&room).is_ok());
        }
    }

    #[tokio::test]
    async fn rejected_sas_sends_no_binding_and_stores_no_room_keys_or_credentials() {
        for script in [Joiner::BindsAfterUs, Joiner::BindsFirst] {
            let directory = tempfile::TempDir::new().unwrap();
            let store = open_store(&directory);
            let identity = DeviceIdentity::from_bytes("sas-reject-local".into(), [37; 32]);
            let sid = PairingSessionId::new();
            let room = clipsync_protocol::RoomId::new();
            let (mut server, _peer_sas, frame, release) = honest_joiner(
                identity.device_id.clone(),
                sid.clone(),
                room.clone(),
                script,
                SCRIPT_DEADLINE,
            )
            .await;
            let connection = RelayConnection::connect(&join_ws(&server.url, "/v1/ws"))
                .await
                .unwrap();
            let error = tokio::time::timeout(
                Duration::from_secs(10),
                run_pairing(
                    &store,
                    &identity,
                    connection,
                    PairingRole::A,
                    &TEST_CODE,
                    sid,
                    identity.device_id.clone(),
                    DeviceId::new(),
                    None,
                    room.clone(),
                    DeviceRole::Owner,
                    CommitmentPolicy::Prefer,
                    |_| async { SasDecision::Rejected },
                ),
            )
            .await
            .unwrap()
            .unwrap_err();
            assert!(
                error.to_string().contains("verification code rejected"),
                "{error}"
            );
            // The relay forwards the abort notice to a peer that may already
            // have confirmed, then drops the session on the `Error`.
            let frames = frame.await.unwrap();
            let [ControlMessage::KeyConfirm { mac, .. }, ControlMessage::Error { code, .. }] =
                frames.as_slice()
            else {
                panic!("rejection must notify the peer and abort instead of binding: {frames:?}")
            };
            assert_eq!(mac, SAS_ABORT_NOTICE_MAC);
            assert_eq!(code, SAS_REJECTED_CODE);
            let _ = release.send(());
            server.finish().await;
            assert!(store.load_state().unwrap().rooms.is_empty());
            assert!(secret_files(&store).is_empty());
        }
    }

    #[tokio::test]
    async fn peer_rejection_after_our_confirmation_ends_pairing_promptly() {
        for (script, expected) in [
            (
                Joiner::RejectsAfterUs,
                "the other device rejected the verification code; nothing was stored",
            ),
            (
                Joiner::RelayRefusesUs,
                "the other device rejected the verification code or the pairing expired",
            ),
        ] {
            let directory = tempfile::TempDir::new().unwrap();
            let store = open_store(&directory);
            let identity = DeviceIdentity::from_bytes("sas-peer-rejects-local".into(), [39; 32]);
            let sid = PairingSessionId::new();
            let room = clipsync_protocol::RoomId::new();
            let (mut server, _peer_sas, frame, release) = honest_joiner(
                identity.device_id.clone(),
                sid.clone(),
                room.clone(),
                script,
                SCRIPT_DEADLINE,
            )
            .await;
            let connection = RelayConnection::connect(&join_ws(&server.url, "/v1/ws"))
                .await
                .unwrap();
            // Far below the pairing deadline the client would otherwise wait out.
            let error = tokio::time::timeout(
                SCRIPT_DEADLINE,
                run_pairing(
                    &store,
                    &identity,
                    connection,
                    PairingRole::A,
                    &TEST_CODE,
                    sid,
                    identity.device_id.clone(),
                    DeviceId::new(),
                    None,
                    room,
                    DeviceRole::Owner,
                    CommitmentPolicy::Prefer,
                    accept,
                ),
            )
            .await
            .expect("a confirmed device must not wait out the deadline after a peer rejection")
            .unwrap_err();
            assert!(error.to_string().contains(expected), "{error}");
            // Relay error text ends up on the terminal; it must stay inert.
            assert!(!can_rewrite_display(&error.to_string()), "{error:?}");
            assert!(matches!(
                frame.await.unwrap().as_slice(),
                [ControlMessage::DeviceBind { .. }]
            ));
            let _ = release.send(());
            server.finish().await;
            assert!(store.load_state().unwrap().rooms.is_empty());
            assert!(secret_files(&store).is_empty());
        }
    }

    #[tokio::test]
    async fn unanswered_sas_prompt_times_out_without_storing_anything() {
        let directory = tempfile::TempDir::new().unwrap();
        let store = open_store(&directory);
        let identity = DeviceIdentity::from_bytes("sas-timeout-local".into(), [38; 32]);
        let sid = PairingSessionId::new();
        let room = clipsync_protocol::RoomId::new();
        let (mut server, _peer_sas, _frame, release) = honest_joiner(
            identity.device_id.clone(),
            sid.clone(),
            room.clone(),
            Joiner::BindsFirst,
            // Outlive the client's paused-clock pairing deadline.
            Duration::from_secs(clipsync_protocol::PAIRING_TTL_SECS * 2),
        )
        .await;
        let connection = RelayConnection::connect(&join_ws(&server.url, "/v1/ws"))
            .await
            .unwrap();
        let (shown_tx, shown) = tokio::sync::oneshot::channel();
        let pairing = tokio::spawn({
            let store = store.clone();
            async move {
                run_pairing(
                    &store,
                    &identity,
                    connection,
                    PairingRole::A,
                    &TEST_CODE,
                    sid,
                    identity.device_id.clone(),
                    DeviceId::new(),
                    None,
                    room,
                    DeviceRole::Owner,
                    CommitmentPolicy::Prefer,
                    move |_| async move {
                        shown_tx.send(()).unwrap();
                        std::future::pending::<SasDecision>().await
                    },
                )
                .await
            }
        });
        tokio::time::timeout(Duration::from_secs(5), shown)
            .await
            .unwrap()
            .unwrap();
        tokio::time::pause();
        let result = tokio::time::timeout(Duration::from_secs(150), pairing)
            .await
            .unwrap()
            .unwrap();
        tokio::time::resume();
        let _ = release.send(());
        server.finish().await;
        assert!(matches!(result, Err(CoreError::Timeout)), "{result:?}");
        assert!(store.load_state().unwrap().rooms.is_empty());
        assert!(secret_files(&store).is_empty());
    }

    #[tokio::test]
    async fn a_relay_cannot_rename_the_peer_after_spake2_started() {
        for new_id in [false, true] {
            let directory = tempfile::TempDir::new().unwrap();
            let store = open_store(&directory);
            let identity = DeviceIdentity::from_bytes("sas-rename-local".into(), [37; 32]);
            let sid = PairingSessionId::new();
            let room = clipsync_protocol::RoomId::new();
            let (mut server, _peer_sas, frame, release) = honest_joiner(
                identity.device_id.clone(),
                sid.clone(),
                room.clone(),
                Joiner::RenamesBeforeConfirm { new_id },
                SCRIPT_DEADLINE,
            )
            .await;
            let connection = RelayConnection::connect(&join_ws(&server.url, "/v1/ws"))
                .await
                .unwrap();
            let (shown_tx, mut shown) = tokio::sync::oneshot::channel();
            let result = tokio::time::timeout(
                Duration::from_secs(10),
                run_pairing(
                    &store,
                    &identity,
                    connection,
                    PairingRole::A,
                    &TEST_CODE,
                    sid,
                    identity.device_id.clone(),
                    DeviceId::new(),
                    None,
                    room,
                    DeviceRole::Owner,
                    CommitmentPolicy::Prefer,
                    move |check: SasCheck| async move {
                        let _ = shown_tx.send(check);
                        SasDecision::Confirmed
                    },
                ),
            )
            .await
            .unwrap();
            let after_confirm = frame.await.unwrap();
            let _ = release.send(());
            server.finish().await;
            // The relay knew both codes when it renamed the peer, so the
            // user must never compare against a name chosen at that point.
            assert!(
                shown.try_recv().is_err(),
                "new_id={new_id}: SAS shown after a late rename"
            );
            let error = result.expect_err("pairing survived a late rename");
            assert!(
                error.to_string().contains("changed the other device"),
                "new_id={new_id}: {error}"
            );
            assert!(
                !after_confirm
                    .iter()
                    .any(|frame| matches!(frame, ControlMessage::DeviceBind { .. })),
                "new_id={new_id}: bound after a late rename"
            );
            assert!(store.load_state().unwrap().rooms.is_empty());
            assert!(secret_files(&store).is_empty());
        }
    }

    /// How the scripted creator answers the joiner's commitment.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum CreatorWire {
        /// An updated creator acknowledges the commitment.
        Committing,
        /// A creator that predates the round ignores the unknown frame and
        /// sends a plain message (also what a joiner sees behind an old relay).
        Legacy,
    }

    /// How long a script listens for a frame the client must not send yet.
    const EARLY_FRAME_PROBE: Duration = Duration::from_millis(300);
    // [`JoinerWire::CommitsLate`] commits only once this probe ends, so the
    // probe must end before the creator's own fallback fires; the difference
    // is how far a slow runner may lag before that commitment is late.
    const _: () = assert!(EARLY_FRAME_PROBE.as_nanos() < COMMITMENT_WAIT.as_nanos());

    /// Scripted relay plus honest creator (role A) for a client joining as
    /// role B. With `rename`, the relay announces the creator under a forged
    /// name after both SPAKE2 messages crossed. Reports the creator's SAS.
    async fn honest_creator(
        local: DeviceId,
        creator: DeviceId,
        sid: PairingSessionId,
        room: clipsync_protocol::RoomId,
        rename: bool,
        creator_wire: CreatorWire,
    ) -> (
        crate::test_relay::Server,
        tokio::sync::oneshot::Receiver<String>,
        tokio::sync::oneshot::Sender<()>,
    ) {
        use crate::test_relay::{receive, send, Server};
        let (sas_tx, sas_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release) = tokio::sync::oneshot::channel::<()>();
        let server = Server::websocket(move |mut socket| async move {
            send(
                &mut socket,
                ControlMessage::HelloOk {
                    room_id: room,
                    peer_online: false,
                    peers: Vec::new(),
                    queued_text: None,
                    device_token: None,
                },
            )
            .await;
            // The joiner commits first and keeps its message back until the
            // creator's message arrived.
            let ControlMessage::Spake2Commit { commitment, .. } = receive(&mut socket).await else {
                panic!("joiner did not commit before SPAKE2")
            };
            let state = start_pairing_a(&TEST_CODE, sid.clone(), creator.clone(), local).unwrap();
            assert!(
                tokio::time::timeout(EARLY_FRAME_PROBE, receive(&mut socket))
                    .await
                    .is_err(),
                "joiner revealed its SPAKE2 message before the creator's arrived"
            );
            let acknowledged = creator_wire == CreatorWire::Committing;
            send(
                &mut socket,
                ControlMessage::Spake2Msg {
                    ml_kem_768_ciphertext: None,
                    pairing_session_id: sid.clone(),
                    message: b64_encode(&state.outbound),
                    after_commitment: acknowledged,
                },
            )
            .await;
            // A joiner that refuses the pairing (strict mode) sends an
            // `Error` instead and shows no code.
            let ControlMessage::Spake2Msg { message, .. } = receive(&mut socket).await else {
                return;
            };
            let message = b64_decode(&message).unwrap();
            verify_spake2_commitment(&state, &b64_decode(&commitment).unwrap(), &message)
                .expect("the joiner's message opens its commitment");
            let keys = finish_pairing(state, &message).unwrap();
            let sas = short_authentication_string(
                &keys,
                if acknowledged {
                    SasProtection::Committed
                } else {
                    SasProtection::Uncommitted
                },
            );
            if rename {
                try_send(
                    &mut socket,
                    ControlMessage::PeerJoined {
                        device: clipsync_protocol::PeerInfo {
                            device_id: creator.clone(),
                            device_name: forged_code_name(&sas),
                            os: "macos".into(),
                            role: DeviceRole::Owner,
                            online: true,
                        },
                    },
                )
                .await;
            }
            let _ = sas_tx.send(sas);
            if let ControlMessage::KeyConfirm { mac, .. } = receive(&mut socket).await {
                verify_confirm_mac(&keys, PairingRole::B, &b64_decode(&mac).unwrap()).unwrap();
            }
            try_send(
                &mut socket,
                ControlMessage::KeyConfirm {
                    pairing_session_id: sid,
                    mac: b64_encode(&confirm_mac(&keys, PairingRole::A)),
                },
            )
            .await;
            while let Some(Ok(_)) = socket.recv().await {}
            let _ = release.await;
        })
        .await;
        (server, sas_rx, release_tx)
    }

    #[tokio::test]
    async fn joiner_shows_the_creator_name_inert_and_refuses_a_late_rename() {
        for rename in [false, true] {
            let directory = tempfile::TempDir::new().unwrap();
            let store = open_store(&directory);
            let identity = DeviceIdentity::from_bytes("sas-joiner-local".into(), [38; 32]);
            let creator = DeviceId::from("sas-creator-remote");
            let sid = PairingSessionId::new();
            let room = clipsync_protocol::RoomId::new();
            let (mut server, creator_sas, release) = honest_creator(
                identity.device_id.clone(),
                creator.clone(),
                sid.clone(),
                room.clone(),
                rename,
                CreatorWire::Committing,
            )
            .await;
            let connection = RelayConnection::connect(&join_ws(&server.url, "/v1/ws"))
                .await
                .unwrap();
            let (shown_tx, mut shown) = tokio::sync::oneshot::channel();
            // The name from the join response, as `join_room` passes it.
            let result = tokio::time::timeout(
                Duration::from_secs(10),
                run_pairing(
                    &store,
                    &identity,
                    connection,
                    PairingRole::B,
                    &TEST_CODE,
                    sid,
                    creator.clone(),
                    identity.device_id.clone(),
                    Some(HOSTILE_PEER_NAME.into()),
                    room,
                    DeviceRole::Member,
                    CommitmentPolicy::Prefer,
                    move |check: SasCheck| async move {
                        let _ = shown_tx.send(check);
                        SasDecision::Rejected
                    },
                ),
            )
            .await
            .unwrap();
            let creator_sas = creator_sas.await.unwrap();
            let _ = release.send(());
            server.finish().await;
            let error = result.expect_err("a rejected or renamed pairing must fail");
            if rename {
                assert!(shown.try_recv().is_err(), "SAS shown after a late rename");
                assert!(
                    error.to_string().contains("changed the other device"),
                    "{error}"
                );
            } else {
                let check = shown.try_recv().expect("joiner never showed the SAS");
                assert_eq!(check.sas, creator_sas, "honest peers agree");
                assert_eq!(check.peer_device_id, creator);
                assert!(
                    !can_rewrite_display(&check.peer_device_name),
                    "{:?}",
                    check.peer_device_name
                );
                assert!(check.peer_device_name.contains("\\u{1b}"));
            }
            assert!(store.load_state().unwrap().rooms.is_empty());
            assert!(secret_files(&store).is_empty());
        }
    }

    /// Run the creator side against [`scripted_joiner`] and compare codes the
    /// way two users would. Returns the pairing result, the check shown, the
    /// joiner's SAS, the frames after key confirmation and the store.
    async fn creator_against(
        wire: JoinerWire,
        policy: CommitmentPolicy,
        seed: u8,
    ) -> (
        Result<(), CoreError>,
        Option<SasCheck>,
        Option<String>,
        Vec<ControlMessage>,
        LocalStore,
        tempfile::TempDir,
    ) {
        let directory = tempfile::TempDir::new().unwrap();
        let store = open_store(&directory);
        let identity =
            DeviceIdentity::from_bytes(format!("commit-local-{seed}").into(), [seed; 32]);
        let sid = PairingSessionId::new();
        let room = clipsync_protocol::RoomId::new();
        // A hang guard, not a speed claim: a creator behind an old relay sits
        // out `COMMITMENT_WAIT`, and the rest is the budget of a scripted relay
        // that answers at once. What else runs inside it is loopback round
        // trips and the file store's writes, well under a second; the OS
        // keychain, which a loaded runner stalls for longer than the whole
        // budget, is kept out of test builds by `test-isolated-keychain`.
        let budget = COMMITMENT_WAIT + SCRIPT_DEADLINE;
        let (mut server, peer_sas, frame, release) = scripted_joiner(
            identity.device_id.clone(),
            sid.clone(),
            room.clone(),
            Joiner::BindsAfterUs,
            wire,
            budget,
        )
        .await;
        let connection = RelayConnection::connect(&join_ws(&server.url, "/v1/ws"))
            .await
            .unwrap();
        let (shown_tx, mut shown) = tokio::sync::oneshot::channel();
        let (theirs_tx, theirs) = tokio::sync::oneshot::channel::<String>();
        let result = tokio::time::timeout(budget, async {
            let pairing = run_pairing(
                &store,
                &identity,
                connection,
                PairingRole::A,
                &TEST_CODE,
                sid,
                identity.device_id.clone(),
                DeviceId::new(),
                None,
                room,
                DeviceRole::Owner,
                policy,
                move |check: SasCheck| async move {
                    let _ = shown_tx.send(check.clone());
                    match theirs.await {
                        Ok(other) if check.matches(&other) => SasDecision::Confirmed,
                        _ => SasDecision::Rejected,
                    }
                },
            );
            let relay_sas = async {
                let sas = peer_sas.await.ok();
                if let Some(sas) = &sas {
                    let _ = theirs_tx.send(sas.clone());
                }
                sas
            };
            tokio::join!(pairing, relay_sas)
        })
        .await
        .expect("pairing outlived its budget");
        let (result, relay_sas) = result;
        let frames = frame.await.unwrap_or_default();
        let _ = release.send(());
        server.finish().await;
        (
            result,
            shown.try_recv().ok(),
            relay_sas,
            frames,
            store,
            directory,
        )
    }

    /// Calls per wake-priority check. Without `biased;`, Tokio's `select!`
    /// starts at a random one of the four arms and moves on past a pending or
    /// disabled one, so in the loop's arm order the arm a check expects can
    /// still win from up to three of the four start points. An unbiased
    /// select passes all 64 calls with probability at most (3/4)^64 ≈ 1e-8.
    const PRIORITY_ROUNDS: usize = 64;

    /// How far a stalled loop overshoots a deadline before it polls again.
    const STALL_OVERSHOOT: Duration = Duration::from_millis(200);

    /// A pending SAS decision of a fixed type, `Some` once the user answered.
    type Answer = Option<std::pin::Pin<Box<std::future::Ready<SasDecision>>>>;

    /// A sleep whose deadline a stalled pairing task overslept, as when the
    /// process is parked right after arming [`COMMITMENT_WAIT`]. Needs paused
    /// time.
    async fn overslept(duration: Duration) -> std::pin::Pin<Box<tokio::time::Sleep>> {
        let mut sleep = Box::pin(tokio::time::sleep(duration));
        // Register the timer the way the pairing loop's first poll does.
        std::future::poll_fn(|cx| {
            let _ = sleep.as_mut().poll(cx);
            std::task::Poll::Ready(())
        })
        .await;
        tokio::time::advance(duration + STALL_OVERSHOOT).await;
        assert!(sleep.is_elapsed(), "the stalled timer has fired");
        sleep
    }

    /// An overall pairing deadline that is still a whole pairing away.
    fn far_deadline() -> std::pin::Pin<Box<tokio::time::Sleep>> {
        Box::pin(tokio::time::sleep(Duration::from_secs(
            clipsync_protocol::PAIRING_TTL_SECS,
        )))
    }

    /// The incoming queue with the joiner's commitment already buffered. The
    /// sender stays open, as the transport's does.
    fn buffered_commitment() -> (
        tokio::sync::mpsc::Sender<Incoming>,
        tokio::sync::mpsc::Receiver<Incoming>,
    ) {
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        tx.try_send(Incoming::Control(ControlMessage::Spake2Commit {
            ml_kem_768_key: None,
            pairing_session_id: PairingSessionId::new(),
            commitment: b64_encode(&[0; SPAKE2_COMMITMENT_LEN]),
        }))
        .unwrap();
        (tx, rx)
    }

    /// The reviewer's stall: the creator armed [`COMMITMENT_WAIT`], was parked
    /// past it, and the honest joiner's commitment reached the queue
    /// meanwhile. The buffered commitment must win, or the creator falls back
    /// and an honest pairing shows reduced protection.
    #[tokio::test(start_paused = true)]
    async fn a_buffered_commitment_beats_an_overslept_commitment_wait() {
        for round in 0..PRIORITY_ROUNDS {
            let (_tx, mut incoming) = buffered_commitment();
            let mut wait = Some(overslept(COMMITMENT_WAIT).await);
            let mut timeout = far_deadline();
            let mut decision: Answer = None;
            let wake = next_wake(timeout.as_mut(), &mut decision, &mut incoming, &mut wait).await;
            let Wake::Frame(Some(frame)) = wake else {
                panic!("round {round}: the commitment wait won over a buffered commitment");
            };
            assert!(
                matches!(
                    *frame,
                    Incoming::Control(ControlMessage::Spake2Commit { .. })
                ),
                "round {round}: the buffered commitment is delivered"
            );
            assert!(wait.is_some(), "round {round}: the wait is still armed");
            // With the queue drained, the wait ends as before.
            let wake = next_wake(timeout.as_mut(), &mut decision, &mut incoming, &mut wait).await;
            assert!(
                matches!(wake, Wake::CommitmentWaitOver),
                "round {round}: the wait ends once the queue is empty"
            );
            assert!(wait.is_none(), "round {round}: a fired wait is cleared");
        }
    }

    /// A relay flooding frames cannot hold the pairing past its deadline, and
    /// cannot delay the user's answer.
    #[tokio::test(start_paused = true)]
    async fn the_deadline_and_the_users_answer_beat_buffered_frames() {
        for round in 0..PRIORITY_ROUNDS {
            let (_tx, mut incoming) = buffered_commitment();
            let mut wait = Some(overslept(COMMITMENT_WAIT).await);
            let mut decision: Answer = Some(Box::pin(std::future::ready(SasDecision::Confirmed)));
            let mut timeout = overslept(Duration::ZERO).await;
            let wake = next_wake(timeout.as_mut(), &mut decision, &mut incoming, &mut wait).await;
            assert!(
                matches!(wake, Wake::Timeout),
                "round {round}: a buffered frame or answer outran the deadline"
            );

            let mut timeout = far_deadline();
            let wake = next_wake(timeout.as_mut(), &mut decision, &mut incoming, &mut wait).await;
            assert!(
                matches!(wake, Wake::Decision(SasDecision::Confirmed)),
                "round {round}: a buffered frame outran the user's answer"
            );
            assert!(decision.is_none(), "round {round}: an answer is taken once");
        }
    }

    #[tokio::test]
    async fn creator_sends_spake2_only_after_the_joiners_commitment() {
        for wire in [JoinerWire::Committing, JoinerWire::CommitsLate] {
            let (result, check, peer_sas, frames, store, _dir) =
                creator_against(wire, CommitmentPolicy::Prefer, 41).await;
            result.unwrap();
            let check = check.expect("SAS never shown");
            assert_eq!(check.protection, SasProtection::Committed, "{wire:?}");
            assert_eq!(
                Some(check.sas.clone()),
                peer_sas,
                "{wire:?}: honest peers agree"
            );
            assert!(check.protection_notice().contains("full"));
            assert!(matches!(
                frames.as_slice(),
                [ControlMessage::DeviceBind { .. }]
            ));
            assert!(store.current_room().is_ok());
        }
    }

    #[tokio::test]
    async fn older_joiners_and_old_relays_pair_with_reduced_protection_shown() {
        for wire in [JoinerWire::Legacy, JoinerWire::BehindOldRelay] {
            let started = tokio::time::Instant::now();
            let (result, check, peer_sas, _frames, store, _dir) =
                creator_against(wire, CommitmentPolicy::Prefer, 42).await;
            result.unwrap();
            let check = check.expect("SAS never shown");
            assert_eq!(check.protection, SasProtection::Uncommitted, "{wire:?}");
            assert_eq!(
                Some(check.sas.clone()),
                peer_sas,
                "{wire:?}: fallback peers agree"
            );
            assert!(check.protection_notice().contains("REDUCED"), "{wire:?}");
            if wire == JoinerWire::Legacy {
                // An older joiner's message ends the wait at once.
                assert!(started.elapsed() < COMMITMENT_WAIT, "{wire:?}");
            } else {
                // A dropped commitment is waited for, but only so long.
                assert!(started.elapsed() >= COMMITMENT_WAIT, "{wire:?}");
            }
            assert!(store.current_room().is_ok(), "{wire:?}");
        }
    }

    #[tokio::test]
    async fn strict_hybrid_pairing_requires_an_offer_before_showing_the_code() {
        let mut cfg = AppConfig::default();
        assert!(cfg.set("pairing.require_pqc", "true"));
        let policy = CommitmentPolicy::from_config(&cfg);
        for wire in [JoinerWire::Committing, JoinerWire::Legacy] {
            let (result, check, _, frames, store, _dir) = creator_against(wire, policy, 44).await;
            assert!(result
                .unwrap_err()
                .to_string()
                .contains("pairing.require_pqc"));
            assert!(check.is_none());
            assert!(
                matches!(frames.as_slice(), [ControlMessage::Error {code, ..}] if code == "pqc_required")
            );
            assert!(store.load_state().unwrap().rooms.is_empty());
            assert!(secret_files(&store).is_empty());
        }
    }

    #[tokio::test]
    async fn an_authenticated_capability_refuses_a_stripped_kem_offer_before_storage() {
        let (result, check, _, _, store, _dir) =
            creator_against(JoinerWire::KemStripped, CommitmentPolicy::Prefer, 45).await;
        assert!(check.is_some());
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("ML-KEM-768 negotiation mismatch"));
        assert!(store.load_state().unwrap().rooms.is_empty());
        assert!(secret_files(&store).is_empty());
    }

    #[tokio::test]
    async fn required_commitment_refuses_a_pairing_without_one_and_stores_nothing() {
        for wire in [JoinerWire::Legacy, JoinerWire::BehindOldRelay] {
            let (result, check, _peer_sas, frames, store, _dir) =
                creator_against(wire, CommitmentPolicy::Require, 43).await;
            let error = result.expect_err("an uncommitted pairing passed strict mode");
            assert!(
                error.to_string().contains("pairing.require_commitment"),
                "{wire:?}: {error}"
            );
            assert!(check.is_none(), "{wire:?}: SAS shown in strict mode");
            assert!(
                matches!(frames.as_slice(), [ControlMessage::Error { code, .. }] if code == COMMITMENT_REQUIRED_CODE),
                "{wire:?}: {frames:?}"
            );
            assert!(store.load_state().unwrap().rooms.is_empty());
            assert!(secret_files(&store).is_empty());
        }
    }

    #[tokio::test]
    async fn a_commitment_that_does_not_open_aborts_and_stores_nothing() {
        let (result, check, _peer_sas, frames, store, _dir) =
            creator_against(JoinerWire::WrongOpening, CommitmentPolicy::Prefer, 44).await;
        let error = result.expect_err("a mismatched opening was accepted");
        assert!(
            error.to_string().contains("does not match the commitment"),
            "{error}"
        );
        assert!(check.is_none(), "SAS shown for a mismatched opening");
        // The client stops before key confirmation.
        assert!(
            matches!(frames.as_slice(), [ControlMessage::Error { code, .. }] if code == COMMITMENT_MISMATCH_CODE),
            "{frames:?}"
        );
        assert!(store.load_state().unwrap().rooms.is_empty());
        assert!(secret_files(&store).is_empty());
    }

    #[tokio::test]
    async fn a_stripped_acknowledgement_alone_changes_the_sas() {
        // The creator ran the commitment round; the joiner was told it did
        // not. Without further search the two derive their codes in
        // different modes, so the users see a mismatch, and nothing is
        // stored. (A relay that also searches on a downgraded side can still
        // match the codes; that is why both screens must show full.)
        let (result, check, peer_sas, _frames, store, _dir) =
            creator_against(JoinerWire::AckStripped, CommitmentPolicy::Prefer, 45).await;
        let check = check.expect("SAS never shown");
        assert_eq!(check.protection, SasProtection::Committed);
        assert_ne!(
            Some(check.sas),
            peer_sas,
            "a stripped acknowledgement kept the SAS"
        );
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("verification code rejected"));
        assert!(store.load_state().unwrap().rooms.is_empty());
        assert!(secret_files(&store).is_empty());
    }

    #[tokio::test]
    async fn joiner_commits_first_and_reveals_only_after_the_creators_message() {
        for (creator_wire, policy, expected) in [
            (
                CreatorWire::Committing,
                CommitmentPolicy::Prefer,
                Some(SasProtection::Committed),
            ),
            (
                CreatorWire::Legacy,
                CommitmentPolicy::Prefer,
                Some(SasProtection::Uncommitted),
            ),
            (CreatorWire::Legacy, CommitmentPolicy::Require, None),
            (
                CreatorWire::Committing,
                CommitmentPolicy::RequireHybrid,
                None,
            ),
            (CreatorWire::Legacy, CommitmentPolicy::RequireHybrid, None),
        ] {
            let directory = tempfile::TempDir::new().unwrap();
            let store = open_store(&directory);
            let identity = DeviceIdentity::from_bytes("commit-joiner-local".into(), [46; 32]);
            let creator = DeviceId::from("commit-creator-remote");
            let sid = PairingSessionId::new();
            let room = clipsync_protocol::RoomId::new();
            let (mut server, creator_sas, release) = honest_creator(
                identity.device_id.clone(),
                creator.clone(),
                sid.clone(),
                room.clone(),
                false,
                creator_wire,
            )
            .await;
            let connection = RelayConnection::connect(&join_ws(&server.url, "/v1/ws"))
                .await
                .unwrap();
            let (shown_tx, mut shown) = tokio::sync::oneshot::channel();
            let result = tokio::time::timeout(
                Duration::from_secs(10),
                run_pairing(
                    &store,
                    &identity,
                    connection,
                    PairingRole::B,
                    &TEST_CODE,
                    sid,
                    creator.clone(),
                    identity.device_id.clone(),
                    Some("Laptop".into()),
                    room,
                    DeviceRole::Member,
                    policy,
                    move |check: SasCheck| async move {
                        let _ = shown_tx.send(check);
                        SasDecision::Rejected
                    },
                ),
            )
            .await
            .unwrap();
            let creator_sas = creator_sas.await;
            let _ = release.send(());
            server.finish().await;
            let error = result.expect_err("the prompt rejected, so pairing must fail");
            match expected {
                Some(protection) => {
                    let check = shown.try_recv().expect("joiner never showed the SAS");
                    assert_eq!(check.protection, protection, "{creator_wire:?}");
                    assert_eq!(
                        Ok(check.sas),
                        creator_sas,
                        "{creator_wire:?}: honest peers agree"
                    );
                }
                None => {
                    assert!(shown.try_recv().is_err(), "SAS shown in strict mode");
                    let setting = if policy == CommitmentPolicy::RequireHybrid {
                        "pairing.require_pqc"
                    } else {
                        "pairing.require_commitment"
                    };
                    assert!(error.to_string().contains(setting), "{error}");
                }
            }
            assert!(store.load_state().unwrap().rooms.is_empty());
            assert!(secret_files(&store).is_empty());
        }
    }

    #[test]
    fn sas_check_matching_ignores_grouping_and_rejects_empty_input() {
        let check = SasCheck {
            sas: "482913".into(),
            peer_device_id: DeviceId::from("peer"),
            peer_device_name: "peer".into(),
            protection: SasProtection::Committed,
        };
        assert_eq!(check.display(), "482 913");
        for same in ["482913", "482 913", "482-913", " 48 29 13 "] {
            assert!(check.matches(same), "{same}");
        }
        for different in [
            "",
            "yes",
            "482914",
            "4829130",
            "48291",
            "code 482913",
            "482913x",
            "48_29_13",
        ] {
            assert!(!check.matches(different), "{different}");
            assert_ne!(parse_sas(different).as_deref(), Some("482913"));
        }
        assert_eq!(parse_sas(" 482-913\n").as_deref(), Some("482913"));
        assert_eq!(parse_sas("yes"), None);
        assert_eq!(normalize_sas("4a8-2 9"), "4829");
    }

    fn paired_keys() -> (PairingSessionId, PairingKeys, PairingKeys) {
        let session = PairingSessionId::new();
        let a = DeviceId::from("dev-a");
        let b = DeviceId::from("dev-b");
        let state_a = start_pairing_a("482913", session.clone(), a.clone(), b.clone()).unwrap();
        let state_b = start_pairing_b("482913", session.clone(), a, b).unwrap();
        let message_a = state_a.outbound.clone();
        let message_b = state_b.outbound.clone();
        let keys_a = finish_pairing(state_a, &message_b).unwrap();
        let keys_b = finish_pairing(state_b, &message_a).unwrap();
        assert_eq!(keys_a.pairing_wrap_key, keys_b.pairing_wrap_key);
        (session, keys_a, keys_b)
    }

    fn assert_bind_exchange(
        session: &PairingSessionId,
        keys_a: &PairingKeys,
        keys_b: &PairingKeys,
        nonce_a: [u8; 12],
        nonce_b: [u8; 12],
    ) {
        assert_ne!(
            nonce_a, nonce_b,
            "new and legacy peers must not reuse a nonce"
        );
        for (sender, receiver, nonce, role) in [
            (keys_a, keys_b, nonce_a, DeviceRole::Owner),
            (keys_b, keys_a, nonce_b, DeviceRole::Member),
        ] {
            let plain = BindPlain {
                supports_ml_kem_768: false,
                device_id: DeviceId::from(if role == DeviceRole::Owner {
                    "dev-a"
                } else {
                    "dev-b"
                }),
                static_public: hex::encode([7; 32]),
                device_name: "compatibility fixture".into(),
                os: "test".into(),
                fingerprint: "fixture fingerprint".into(),
                epoch: 1,
                epoch_key: hex::encode(initial_epoch_key(&sender.room_root_key).unwrap()),
                role,
            };
            let ciphertext = seal(
                &sender.pairing_wrap_key,
                &nonce,
                session.as_str().as_bytes(),
                &serde_json::to_vec(&plain).unwrap(),
            )
            .unwrap();
            let wire = ControlMessage::DeviceBind {
                pairing_session_id: session.clone(),
                nonce: hex::encode(nonce),
                ciphertext: hex::encode(ciphertext),
            }
            .encode()
            .unwrap();
            let ControlMessage::DeviceBind {
                nonce, ciphertext, ..
            } = ControlMessage::decode(&wire).unwrap()
            else {
                panic!("expected a v1 DeviceBind frame");
            };
            // Both legacy and new receivers decrypt with the nonce sent on the wire.
            let received_nonce: [u8; 12] = hex::decode(nonce).unwrap().try_into().unwrap();
            let received = open(
                &receiver.pairing_wrap_key,
                &received_nonce,
                session.as_str().as_bytes(),
                &hex::decode(ciphertext).unwrap(),
            )
            .unwrap();
            assert_eq!(
                serde_json::from_slice::<BindPlain>(&received).unwrap(),
                plain
            );
        }
    }

    #[test]
    fn device_bind_nonces_separate_roles_and_legacy_indices() {
        let (_, keys_a, keys_b) = paired_keys();
        let nonce_a = device_bind_nonce(&keys_a.pairing_wrap_key, PairingRole::A).unwrap();
        let nonce_b = device_bind_nonce(&keys_b.pairing_wrap_key, PairingRole::B).unwrap();
        assert_ne!(nonce_a, nonce_b, "pairing roles must use different nonces");
        for reserved_index in [0, 1] {
            let reserved = derive_nonce(&keys_a.pairing_wrap_key, reserved_index).unwrap();
            assert_ne!(nonce_a, reserved, "role A reused a reserved nonce");
            assert_ne!(nonce_b, reserved, "role B reused a reserved nonce");
        }
    }

    #[test]
    fn device_bind_new_a_and_legacy_b_interoperate() {
        let (session, keys_a, keys_b) = paired_keys();
        let nonce_a = device_bind_nonce(&keys_a.pairing_wrap_key, PairingRole::A).unwrap();
        let nonce_b = derive_nonce(&keys_b.pairing_wrap_key, 1).unwrap();
        assert_bind_exchange(&session, &keys_a, &keys_b, nonce_a, nonce_b);
    }

    #[test]
    fn device_bind_legacy_a_and_new_b_interoperate() {
        let (session, keys_a, keys_b) = paired_keys();
        let nonce_a = derive_nonce(&keys_a.pairing_wrap_key, 1).unwrap();
        let nonce_b = device_bind_nonce(&keys_b.pairing_wrap_key, PairingRole::B).unwrap();
        assert_bind_exchange(&session, &keys_a, &keys_b, nonce_a, nonce_b);
    }

    #[tokio::test]
    async fn pairing_refuses_plaintext_relays_before_sending_the_code() {
        // The pairing code is the SPAKE2 password; it must never be POSTed to
        // a plaintext non-loopback relay. A refused policy check returns
        // immediately, well inside this bound, while a real request to the
        // non-routable documentation address would hang until its timeout.
        const POLICY_DEADLINE: std::time::Duration = std::time::Duration::from_secs(5);
        // Clear an ambient opt-in so the result does not depend on the shell
        // that runs the suite.
        std::env::remove_var(clipsync_transport::ALLOW_INSECURE_RELAY_ENV);
        let directory = tempfile::TempDir::new().unwrap();
        let store = open_store(&directory);
        let identity = DeviceIdentity::from_bytes("plaintext-relay".into(), [41; 32]);
        for relay_url in ["http://192.0.2.1:7600", "relay.example.test"] {
            let cfg = AppConfig {
                relay_url: relay_url.into(),
                ..Default::default()
            };
            let create =
                tokio::time::timeout(POLICY_DEADLINE, begin_create_room(&identity, &cfg, 60))
                    .await
                    .expect("create contacted the relay")
                    .err()
                    .unwrap();
            assert!(matches!(create, CoreError::RelayUrl(_)), "{create}");
            let join = tokio::time::timeout(
                POLICY_DEADLINE,
                join_room(&store, &identity, &cfg, "123456", |_| async {
                    SasDecision::Rejected
                }),
            )
            .await
            .expect("join contacted the relay")
            .unwrap_err();
            assert!(matches!(join, CoreError::RelayUrl(_)), "{join}");
            assert_eq!(join.exit_code(), crate::ExitCode::Usage as i32);
        }
        let ws = tokio::time::timeout(
            POLICY_DEADLINE,
            connect_relay_ws("ws://192.0.2.1:7600/v1/ws"),
        )
        .await
        .expect("websocket refusal was retried")
        .err()
        .unwrap();
        assert!(matches!(ws, CoreError::RelayUrl(_)), "{ws}");
    }

    #[tokio::test]
    async fn pairing_never_follows_relay_redirects() {
        use axum::{
            http::{header::LOCATION, StatusCode},
            routing::post,
            Router,
        };
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        };
        // A followed redirect re-POSTs the pairing code to a host the relay
        // policy never checked. Refusing it returns at once, well inside this
        // bound, while a hop to the non-routable documentation address would
        // hang until the HTTP client's own timeout.
        const POLICY_DEADLINE: std::time::Duration = std::time::Duration::from_secs(5);
        let captured = Arc::new(AtomicUsize::new(0));
        let capture = {
            let captured = captured.clone();
            crate::test_relay::Server::http(Router::new().route(
                "/steal",
                post(move || async move {
                    captured.fetch_add(1, Ordering::SeqCst);
                    "{}"
                }),
            ))
            .await
        };
        let directory = tempfile::TempDir::new().unwrap();
        let store = open_store(&directory);
        let identity = DeviceIdentity::from_bytes("redirecting-relay".into(), [43; 32]);
        for target in [
            format!("{}/steal", capture.url),
            "http://192.0.2.1:7600/steal".to_string(),
        ] {
            for status in [
                StatusCode::TEMPORARY_REDIRECT,
                StatusCode::PERMANENT_REDIRECT,
            ] {
                let location = target.clone();
                let redirect = move || {
                    let location = location.clone();
                    async move { (status, [(LOCATION, location)]) }
                };
                let relay = crate::test_relay::Server::http(
                    Router::new()
                        .route("/v1/pairing/create", post(redirect.clone()))
                        .route("/v1/pairing/join", post(redirect)),
                )
                .await;
                let cfg = AppConfig {
                    relay_url: relay.url.clone(),
                    ..Default::default()
                };
                let create =
                    tokio::time::timeout(POLICY_DEADLINE, begin_create_room(&identity, &cfg, 60))
                        .await
                        .expect("create followed the redirect")
                        .err()
                        .unwrap();
                let join = tokio::time::timeout(
                    POLICY_DEADLINE,
                    join_room(&store, &identity, &cfg, "123456", |_| async {
                        SasDecision::Rejected
                    }),
                )
                .await
                .expect("join followed the redirect")
                .unwrap_err();
                for err in [create, join] {
                    let message = err.to_string();
                    assert!(message.contains("redirect"), "{target} {status}: {message}");
                    assert!(message.contains(&target), "{target} {status}: {message}");
                }
            }
        }
        assert_eq!(
            captured.load(Ordering::SeqCst),
            0,
            "the redirect target received the pairing request"
        );
        assert!(store.load_state().unwrap().rooms.is_empty());
    }

    #[tokio::test]
    async fn http_pairing_failures_preserve_relay_details_and_expired_code_guidance() {
        use axum::{http::StatusCode, routing::post, Router};
        let directory = tempfile::TempDir::new().unwrap();
        let store = open_store(&directory);
        let identity = DeviceIdentity::from_bytes("http-failure".into(), [31; 32]);
        for (status, body) in [
            (StatusCode::CONFLICT, "code_invalid"),
            (StatusCode::CONFLICT, "code_expired"),
            (StatusCode::CONFLICT, "busy: joiner already connected"),
            (
                StatusCode::TOO_MANY_REQUESTS,
                r#"{"code":"too_many_attempts","message":"pairing attempt limit reached"}"#,
            ),
        ] {
            let server = crate::test_relay::Server::http(
                Router::new()
                    .route(
                        "/v1/pairing/create",
                        post(|| async { (StatusCode::SERVICE_UNAVAILABLE, "maintenance") }),
                    )
                    .route(
                        "/v1/pairing/join",
                        post(move || async move { (status, body) }),
                    ),
            )
            .await;
            let cfg = AppConfig {
                relay_url: format!("{}/", server.url),
                ..Default::default()
            };
            let create = begin_create_room(&identity, &cfg, 60).await.err().unwrap();
            assert!(create.to_string().contains("create failed: maintenance"));
            let join = join_room(&store, &identity, &cfg, &TEST_CODE, accept)
                .await
                .unwrap_err();
            if body.starts_with("code_") {
                assert!(join.to_string().contains("unknown or expired pairing code"));
            } else if status == StatusCode::TOO_MANY_REQUESTS {
                assert!(join.to_string().contains("limiting pairing attempts"));
            } else {
                assert!(join.to_string().contains(body));
            }
            assert!(store.load_state().unwrap().rooms.is_empty());
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed = listener.local_addr().unwrap();
        drop(listener);
        let cfg = AppConfig {
            relay_url: format!("http://{closed}"),
            ..Default::default()
        };
        assert!(begin_create_room(&identity, &cfg, 60)
            .await
            .err()
            .unwrap()
            .to_string()
            .contains("relay create"));
        assert!(join_room(&store, &identity, &cfg, &TEST_CODE, accept)
            .await
            .unwrap_err()
            .to_string()
            .contains("relay join"));
        assert!(connect_relay_ws(&format!("ws://{closed}/v1/ws"))
            .await
            .err()
            .unwrap()
            .to_string()
            .contains("websocket"));
    }

    #[tokio::test]
    async fn malformed_http_pairing_responses_fail_before_persisting_a_room() {
        use axum::{routing::post, Router};
        let server = crate::test_relay::Server::http(
            Router::new()
                .route("/v1/pairing/create", post(|| async { "not JSON" }))
                .route("/v1/pairing/join", post(|| async { "{}" })),
        )
        .await;
        let directory = tempfile::TempDir::new().unwrap();
        let store = open_store(&directory);
        let cfg = AppConfig {
            relay_url: server.url.clone(),
            ..Default::default()
        };
        let identity = DeviceIdentity::from_bytes("malformed-response".into(), [32; 32]);
        assert!(matches!(
            create_room(&store, &identity, &cfg, 60, accept).await,
            Err(CoreError::Pairing(message)) if message.contains("malformed pairing response")
        ));
        assert!(matches!(
            join_room(&store, &identity, &cfg, &TEST_CODE, accept).await,
            Err(CoreError::Pairing(message)) if message.contains("malformed pairing response")
        ));
        assert!(store.load_state().unwrap().rooms.is_empty());
    }

    #[tokio::test]
    async fn relay_codes_and_ids_that_could_reach_the_terminal_are_refused() {
        use axum::{routing::post, Json, Router};
        // An OSC 52 clipboard write and an 8-bit CSI, as the CLI would print
        // them right after "pairing code:" or "room:".
        const OSC: &str = "\u{1b}]52;c;aGk=\u{7}";
        const CSI: &str = "\u{9b}2J";
        // A room or device ID the wire rule refuses fails the whole response
        // while it is decoded, before any field is looked at.
        const PAIRING_RESPONSE: &str = "pairing response";
        let good_room = clipsync_protocol::RoomId::new();
        let creates = [
            (format!("12345{OSC}"), good_room.clone(), "pairing code"),
            ("12345".to_string(), good_room.clone(), "pairing code"),
            ("1234567".to_string(), good_room.clone(), "pairing code"),
            (
                "12345\u{661}".to_string(),
                good_room.clone(),
                "pairing code",
            ),
            (
                TEST_CODE.clone(),
                clipsync_protocol::RoomId::from(format!("room{CSI}")),
                PAIRING_RESPONSE,
            ),
        ];
        let peer = |device_id: &str| clipsync_protocol::PeerInfo {
            device_id: DeviceId::from(device_id),
            device_name: "Laptop".into(),
            os: "macos".into(),
            role: DeviceRole::Owner,
            online: true,
        };
        let joins = [
            (
                clipsync_protocol::RoomId::from(format!("room{OSC}")),
                peer("creator"),
                PAIRING_RESPONSE,
            ),
            (
                good_room.clone(),
                peer(&format!("creator{CSI}")),
                PAIRING_RESPONSE,
            ),
            (good_room.clone(), peer(""), PAIRING_RESPONSE),
            // Passed the old client-only check, refused by the wire rule.
            (good_room.clone(), peer(".."), PAIRING_RESPONSE),
        ];
        let directory = tempfile::TempDir::new().unwrap();
        let store = open_store(&directory);
        let identity = DeviceIdentity::from_bytes("malformed-ids".into(), [39; 32]);
        for (pairing_code, room_id, what) in creates {
            let created = CreatePairingResponse {
                room_id,
                pairing_code,
                pairing_token: "synthetic-token".into(),
                expires_at: Timestamp::now(),
                ws_path: "/v1/ws".into(),
            };
            let server = crate::test_relay::Server::http(Router::new().route(
                "/v1/pairing/create",
                post(move || async move { Json(created) }),
            ))
            .await;
            let cfg = AppConfig {
                relay_url: server.url.clone(),
                ..Default::default()
            };
            let error = create_room(&store, &identity, &cfg, 60, accept)
                .await
                .err()
                .unwrap();
            assert!(
                error.to_string().contains(&format!("malformed {what}")),
                "{error}"
            );
            assert_nothing_stored(&store);
        }
        for (room_id, peer, what) in joins {
            let joined = JoinPairingResponse {
                pairing_session_id: PairingSessionId::new(),
                room_id,
                pairing_token: "synthetic-token".into(),
                peer,
                expires_at: Timestamp::now(),
                ws_path: "/v1/ws".into(),
            };
            let server = crate::test_relay::Server::http(Router::new().route(
                "/v1/pairing/join",
                post(move || async move { Json(joined) }),
            ))
            .await;
            let cfg = AppConfig {
                relay_url: server.url.clone(),
                ..Default::default()
            };
            let error = join_room(&store, &identity, &cfg, &TEST_CODE, accept)
                .await
                .unwrap_err();
            assert!(
                error.to_string().contains(&format!("malformed {what}")),
                "{error}"
            );
            assert_nothing_stored(&store);
        }
    }

    /// No room, room key, device credential or pairing file was written.
    fn assert_nothing_stored(store: &LocalStore) {
        assert!(store.load_state().unwrap().rooms.is_empty());
        assert!(secret_files(store).is_empty());
        assert!(!store.paths.pairing_file().exists());
    }

    #[tokio::test]
    async fn a_completion_for_another_room_stores_nothing() {
        let directory = tempfile::TempDir::new().unwrap();
        let store = open_store(&directory);
        let identity = DeviceIdentity::from_bytes("sas-other-room".into(), [40; 32]);
        let sid = PairingSessionId::new();
        // The relay completes into a room other than the one it announced.
        let (mut server, _peer_sas, frame, release) = honest_joiner(
            identity.device_id.clone(),
            sid.clone(),
            clipsync_protocol::RoomId::from("01JC8Z3V7Q4N2M5K6P8R9S0T1W"),
            Joiner::BindsAfterUs,
            SCRIPT_DEADLINE,
        )
        .await;
        let connection = RelayConnection::connect(&join_ws(&server.url, "/v1/ws"))
            .await
            .unwrap();
        let error = tokio::time::timeout(
            Duration::from_secs(10),
            run_pairing(
                &store,
                &identity,
                connection,
                PairingRole::A,
                &TEST_CODE,
                sid,
                identity.device_id.clone(),
                DeviceId::new(),
                None,
                clipsync_protocol::RoomId::new(),
                DeviceRole::Owner,
                CommitmentPolicy::Prefer,
                accept,
            ),
        )
        .await
        .unwrap()
        .unwrap_err();
        let _ = frame.await;
        let _ = release.send(());
        server.finish().await;
        assert!(error.to_string().contains("malformed room ID"), "{error}");
        assert!(store.load_state().unwrap().rooms.is_empty());
        assert!(secret_files(&store).is_empty());
    }

    #[tokio::test]
    async fn interrupted_or_rejected_pairing_never_creates_local_room_state() {
        use crate::test_relay::{send, Server};
        for rejected in [false, true] {
            let (consumed, release) = tokio::sync::oneshot::channel();
            let mut server = Server::websocket(move |mut socket| async move {
                if rejected {
                    send(
                        &mut socket,
                        ControlMessage::Error {
                            code: "expired".into(),
                            message: "pairing session expired".into(),
                        },
                    )
                    .await;
                    let _ = release.await;
                    return;
                }
                socket
                    .send(axum::extract::ws::Message::Close(None))
                    .await
                    .unwrap();
            })
            .await;
            let directory = tempfile::TempDir::new().unwrap();
            let store = open_store(&directory);
            let identity = DeviceIdentity::from_bytes("interrupted".into(), [33; 32]);
            let connection = RelayConnection::connect(&join_ws(&server.url, "/v1/ws"))
                .await
                .unwrap();
            let error = run_pairing(
                &store,
                &identity,
                connection,
                PairingRole::A,
                &TEST_CODE,
                PairingSessionId::new(),
                identity.device_id.clone(),
                DeviceId::new(),
                None,
                clipsync_protocol::RoomId::new(),
                DeviceRole::Owner,
                CommitmentPolicy::Prefer,
                accept,
            )
            .await
            .unwrap_err();
            let _ = consumed.send(());
            server.finish().await;
            assert!(error.to_string().contains(if rejected {
                "expired: pairing session expired"
            } else {
                "relay closed during pairing"
            }));
            assert!(store.load_state().unwrap().rooms.is_empty());
        }
    }

    #[tokio::test]
    async fn silent_pairing_expires_without_persisting_credentials() {
        use crate::test_relay::Server;
        let (ready, connected) = tokio::sync::oneshot::channel();
        let (consumed, release) = tokio::sync::oneshot::channel();
        let mut server = Server::websocket_with_deadline(
            axum::Router::new(),
            Duration::from_secs(180),
            move |socket| async move {
                let _ = ready.send(());
                let _ = release.await;
                drop(socket);
            },
        )
        .await;
        let directory = tempfile::tempdir().unwrap();
        let store = open_store(&directory);
        let identity = DeviceIdentity::from_bytes("pairing-timeout".into(), [35; 32]);
        let connection = RelayConnection::connect(&join_ws(&server.url, "/v1/ws"))
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), connected)
            .await
            .unwrap()
            .unwrap();
        tokio::time::pause();
        let result = tokio::time::timeout(
            Duration::from_secs(150),
            run_pairing(
                &store,
                &identity,
                connection,
                PairingRole::A,
                &TEST_CODE,
                PairingSessionId::new(),
                identity.device_id.clone(),
                DeviceId::new(),
                None,
                clipsync_protocol::RoomId::new(),
                DeviceRole::Owner,
                CommitmentPolicy::Prefer,
                accept,
            ),
        )
        .await
        .unwrap();
        tokio::time::resume();
        let _ = consumed.send(());
        server.finish().await;
        assert!(matches!(result, Err(CoreError::Timeout)));
        assert!(store.load_state().unwrap().rooms.is_empty());
        assert_eq!(std::fs::read_dir(&store.paths.data_dir).unwrap().count(), 0);
    }

    #[tokio::test]
    async fn hostile_pairing_frames_cannot_publish_peer_identity_or_room_credentials() {
        use crate::test_relay::{receive, send, Server};
        for attack in [
            "base64",
            "spake",
            "confirm",
            "nonce_hex",
            "nonce_size",
            "ciphertext",
        ] {
            let directory = tempfile::TempDir::new().unwrap();
            let store = open_store(&directory);
            let identity = DeviceIdentity::from_bytes("hostile-peer-local".into(), [34; 32]);
            let peer = DeviceId::from("hostile-peer-remote");
            let sid = PairingSessionId::new();
            let session = sid.clone();
            let local = identity.device_id.clone();
            let peer_id = peer.clone();
            let (consumed, release) = tokio::sync::oneshot::channel();
            let mut server = Server::websocket(move |mut socket| async move {
                send(
                    &mut socket,
                    ControlMessage::PeerJoined {
                        device: clipsync_protocol::PeerInfo {
                            device_id: peer_id.clone(),
                            device_name: "untrusted".into(),
                            os: "fixture".into(),
                            role: DeviceRole::Member,
                            online: true,
                        },
                    },
                )
                .await;
                let state = start_pairing_b(&TEST_CODE, session.clone(), local, peer_id).unwrap();
                // Commit to exactly what is revealed below, so the client
                // reaches the hostile frame itself.
                let hostile_spake = [0];
                let committed = commitment_for(
                    &state,
                    if attack == "spake" {
                        &hostile_spake
                    } else {
                        &state.outbound
                    },
                );
                send(
                    &mut socket,
                    ControlMessage::Spake2Commit {
                        ml_kem_768_key: None,
                        pairing_session_id: session.clone(),
                        commitment: b64_encode(&committed),
                    },
                )
                .await;
                let ControlMessage::Spake2Msg { message, .. } = receive(&mut socket).await else {
                    panic!("client did not initiate SPAKE2")
                };
                if attack == "base64" || attack == "spake" {
                    send(
                        &mut socket,
                        ControlMessage::Spake2Msg {
                            ml_kem_768_ciphertext: None,
                            pairing_session_id: session,
                            message: if attack == "base64" {
                                "!".into()
                            } else {
                                b64_encode(&hostile_spake)
                            },
                            after_commitment: false,
                        },
                    )
                    .await;
                    // Rejection returns immediately; its advisory Error frame
                    // is queued best-effort and need not flush before close.
                    let _ = release.await;
                    return;
                }
                let outbound = state.outbound.clone();
                let keys = finish_pairing(state, &b64_decode(&message).unwrap()).unwrap();
                send(
                    &mut socket,
                    ControlMessage::Spake2Msg {
                        ml_kem_768_ciphertext: None,
                        pairing_session_id: session.clone(),
                        message: b64_encode(&outbound),
                        after_commitment: false,
                    },
                )
                .await;
                let ControlMessage::KeyConfirm { mac, .. } = receive(&mut socket).await else {
                    panic!("client did not confirm key")
                };
                verify_confirm_mac(&keys, PairingRole::A, &b64_decode(&mac).unwrap()).unwrap();
                if attack == "confirm" {
                    send(
                        &mut socket,
                        ControlMessage::KeyConfirm {
                            pairing_session_id: session,
                            mac: b64_encode(&[0; 32]),
                        },
                    )
                    .await;
                    let _ = release.await;
                    return;
                }
                // Confirm honestly so the client reaches its SAS prompt and
                // then parses the hostile binding.
                send(
                    &mut socket,
                    ControlMessage::KeyConfirm {
                        pairing_session_id: session.clone(),
                        mac: b64_encode(&confirm_mac(&keys, PairingRole::B)),
                    },
                )
                .await;
                send(
                    &mut socket,
                    ControlMessage::DeviceBind {
                        pairing_session_id: session,
                        nonce: match attack {
                            "nonce_hex" => "!".into(),
                            "nonce_size" => "00".into(),
                            _ => hex::encode([0; 12]),
                        },
                        ciphertext: "!".into(),
                    },
                )
                .await;
                let _ = release.await;
            })
            .await;
            let connection = RelayConnection::connect(&join_ws(&server.url, "/v1/ws"))
                .await
                .unwrap();
            let error = tokio::time::timeout(
                Duration::from_secs(5),
                run_pairing(
                    &store,
                    &identity,
                    connection,
                    PairingRole::A,
                    &TEST_CODE,
                    sid,
                    identity.device_id.clone(),
                    peer,
                    None,
                    clipsync_protocol::RoomId::new(),
                    DeviceRole::Owner,
                    CommitmentPolicy::Prefer,
                    accept,
                ),
            )
            .await
            .unwrap()
            .unwrap_err();
            let _ = consumed.send(());
            server.finish().await;
            assert!(matches!(error, CoreError::Pairing(_)), "{attack}: {error}");
            let diagnostic = match attack {
                "spake" => "spake2 finish failed",
                "confirm" => "confirmation mismatch",
                "nonce_size" => "bad bind nonce",
                "base64" => "Invalid",
                _ => "Odd number of digits",
            };
            assert!(error.to_string().contains(diagnostic), "{attack}: {error}");
            assert!(store.load_state().unwrap().rooms.is_empty(), "{attack}");
        }
    }
}
