//! Copies of one Megolm session, ordered, merged and advanced: vodozemac's
//! `InboundGroupSession::compare`, `merge` and `advance_to` beside olm's
//! `InboundSession.order`, `merge` and `advanceTo`. Each copy is built on
//! both sides from the same key, the exports that make them cross between
//! the sides, and every pair of copies must order alike in both, merge to
//! a copy with the same first index and the same export, and advance alike.

use std::cmp::Ordering;

use vodozemac::megolm::{ExportedSessionKey, GroupSession, InboundGroupSession, MegolmMessage, SessionConfig, SessionKey, SessionOrdering};

use crate::Check;
use crate::zig;

pub const CHECKS: &[Check] = &[
    ("megolm order: copies of vodozemac's session, version 1, order, merge and advance alike in ours and in vodozemac", copies_of_theirs),
    ("megolm order: copies of our session, version 2, order, merge and advance alike in ours and in vodozemac", copies_of_ours),
];

/// How many messages each sender writes.
const MESSAGE_COUNT: u32 = 10;
/// The index up to which the copy from the session key decrypts, so that
/// its latest ratchet is past its first.
const DECRYPTED_UP_TO: u32 = 5;

fn config(version: u8) -> SessionConfig {
    if version == 1 { SessionConfig::version_1() } else { SessionConfig::version_2() }
}

/// A group session's key and its first messages.
struct Sent {
    session_key: Vec<u8>,
    messages: Vec<Vec<u8>>,
}

fn sent_by_theirs(version: u8) -> Sent {
    let mut session = GroupSession::new(config(version));
    let session_key = session.session_key().to_bytes();
    Sent { session_key, messages: (0..MESSAGE_COUNT).map(|i| session.encrypt(format!("message {i}")).to_bytes()).collect() }
}

fn sent_by_ours(version: u8) -> Sent {
    let mut session = zig::OutboundSession::generate(None, version);
    let session_key = session.session_key();
    Sent { session_key, messages: (0..MESSAGE_COUNT).map(|i| session.encrypt(format!("message {i}").as_bytes())).collect() }
}

fn copies_of_theirs() {
    copies(sent_by_theirs(1), sent_by_theirs(1), 1);
}

fn copies_of_ours() {
    copies(sent_by_ours(2), sent_by_ours(2), 2);
}

/// One copy of a session on each side, built alike.
struct Copy {
    what: &'static str,
    ours: zig::InboundSession,
    theirs: InboundGroupSession,
}

impl Copy {
    /// From the session key, of `version`.
    fn from_key(what: &'static str, session_key: &[u8], version: u8) -> Copy {
        Copy {
            what,
            ours: zig::InboundSession::init(session_key, version).unwrap(),
            theirs: InboundGroupSession::new(&SessionKey::from_bytes(session_key).unwrap(), config(version)),
        }
    }

    /// From an export, the same bytes on both sides.
    fn from_export(what: &'static str, exported: &[u8], version: u8) -> Copy {
        Copy {
            what,
            ours: zig::InboundSession::import(exported, version).unwrap(),
            theirs: InboundGroupSession::import(&ExportedSessionKey::from_bytes(exported).unwrap(), config(version)),
        }
    }

    /// Both sides decrypt `message`, or both refuse it, and agree on what
    /// it says.
    fn decrypt(&mut self, message: &[u8]) -> Option<(Vec<u8>, u32)> {
        let ours = self.ours.decrypt(message).ok();
        let theirs = self.theirs.decrypt(&MegolmMessage::from_bytes(message).unwrap()).ok().map(|d| (d.plaintext, d.message_index));
        assert_eq!(ours, theirs, "{}: the sides disagree on a message", self.what);
        ours
    }

    /// The sides hold the same first index and export the same key there,
    /// and decrypt from it and not before it.
    fn agree(&mut self, sent: &Sent) {
        let first = self.ours.first_known_index();
        assert_eq!(first, self.theirs.first_known_index(), "{}", self.what);
        assert_eq!(self.ours.export_at(first).unwrap(), self.theirs.export_at_first_known_index().to_bytes(), "{}", self.what);
        assert_eq!(self.ours.is_verified(), is_verified(&self.theirs), "{}", self.what);
        if first > 0 {
            assert_eq!(self.decrypt(&sent.messages[first as usize - 1]), None, "{}", self.what);
        }
        if first < MESSAGE_COUNT {
            assert_eq!(self.decrypt(&sent.messages[first as usize]).map(|d| d.1), Some(first), "{}", self.what);
        }
    }
}

/// Whether vodozemac holds its session's signing key as verified, which
/// only its pickle tells.
fn is_verified(session: &InboundGroupSession) -> bool {
    serde_json::to_value(session.pickle()).unwrap()["signing_key_verified"].as_bool().unwrap()
}

/// vodozemac's `SessionOrdering` as `InboundSession.order` gives it.
fn ordering(order: Option<Ordering>) -> SessionOrdering {
    match order {
        Some(Ordering::Less) => SessionOrdering::Better,
        Some(Ordering::Equal) => SessionOrdering::Equal,
        Some(Ordering::Greater) => SessionOrdering::Worse,
        None => SessionOrdering::Unconnected,
    }
}

/// The two copies at `i` and `j`, which differ.
fn pair(copies: &mut [Copy], i: usize, j: usize) -> (&mut Copy, &mut Copy) {
    assert_ne!(i, j);
    if i < j {
        let (low, high) = copies.split_at_mut(j);
        (&mut low[i], &mut high[0])
    } else {
        let (low, high) = copies.split_at_mut(i);
        (&mut high[0], &mut low[j])
    }
}

/// A copy from the session key that has decrypted the messages up to
/// `DECRYPTED_UP_TO`, so that its latest ratchet is past its first.
fn decrypted(what: &'static str, sent: &Sent, version: u8) -> Copy {
    let mut copy = Copy::from_key(what, &sent.session_key, version);
    for i in 0..=DECRYPTED_UP_TO {
        assert!(copy.decrypt(&sent.messages[i as usize]).is_some());
    }
    copy
}

/// Copies of the session of `sent`, of `version`, and of `another`, a
/// session of the same version, checked pair by pair.
///
/// No copy from an export decrypts before it is merged. Where a message's
/// signature holds, olm marks a copy from an export verified, as libolm
/// does, and vodozemac leaves it unverified, so the merged copies would
/// differ in that alone.
fn copies(sent: Sent, another: Sent, version: u8) {
    let mut from_key = decrypted("the session key", &sent, version);

    // Exports at several indexes, which each side writes alike and the
    // other imports.
    let exported = |copy: &mut Copy, index: u32| {
        let ours = copy.ours.export_at(index).unwrap();
        let theirs = copy.theirs.export_at(index).unwrap().to_bytes();
        assert_eq!(ours, theirs, "the export at {index}");
        ours
    };
    let at = [0, 3, 7].map(|index| exported(&mut from_key, index));
    // A forged copy: the export at 3 with one byte of the last part of its
    // ratchet changed, the part that each step advances. An export is the
    // version, the index, the ratchet's four parts and the public key.
    let mut forged = at[1].clone();
    forged[1 + 4 + 3 * 32] ^= 0x01;
    let mut advanced = decrypted("the session key, advanced to 7", &sent, version);
    advance(&mut advanced, &sent);

    let other_version = 3 - version;
    let mut copies = vec![
        from_key,
        Copy::from_export("the export at 0", &at[0], version),
        Copy::from_export("the export at 3", &at[1], version),
        Copy::from_export("the export at 7", &at[2], version),
        Copy::from_export("a forged ratchet at 3", &forged, version),
        advanced,
        Copy::from_key("the session key of the other version", &sent.session_key, other_version),
        Copy::from_key("another session's key", &another.session_key, version),
    ];

    // Every pair, each way, and each copy with itself.
    let mut seen = Vec::new();
    for i in 0..copies.len() {
        let ours = copies[i].ours.order(&copies[i].ours);
        let mut itself = InboundGroupSession::from_pickle(copies[i].theirs.pickle());
        assert_eq!(ordering(ours), copies[i].theirs.compare(&mut itself), "{} with itself", copies[i].what);
        for j in 0..copies.len() {
            if i == j {
                continue;
            }
            let (lhs, rhs) = pair(&mut copies, i, j);
            let what = format!("{} with {}", lhs.what, rhs.what);
            let theirs = lhs.theirs.compare(&mut rhs.theirs);
            assert_eq!(ordering(lhs.ours.order(&rhs.ours)), theirs, "order of {what}");
            seen.push(theirs);

            let ours = lhs.ours.merge(&rhs.ours);
            let theirs = lhs.theirs.merge(&mut rhs.theirs);
            assert_eq!(ours.is_some(), theirs.is_some(), "merge of {what}");
            if let (Some(ours), Some(theirs)) = (ours, theirs) {
                Copy { what: "a merged copy", ours, theirs }.agree(&sent);
            }
        }
    }
    for outcome in [SessionOrdering::Better, SessionOrdering::Equal, SessionOrdering::Worse, SessionOrdering::Unconnected] {
        assert!(seen.contains(&outcome), "no pair of copies is {outcome:?}");
    }
}

/// Advances `copy`, whose latest ratchet is at `DECRYPTED_UP_TO + 1`, to
/// 7, by steps on which the sides must agree: forward, not back nor to
/// where it is, short of its latest ratchet and past it.
fn advance(copy: &mut Copy, sent: &Sent) {
    for (index, moves) in [(2, true), (2, false), (1, false), (4, true), (7, true)] {
        let before = copy.ours.first_known_index();
        copy.ours.advance_to(index);
        assert_eq!(copy.theirs.advance_to(index), moves, "vodozemac's advance_to({index})");
        assert_eq!(copy.ours.first_known_index() != before, moves, "our advanceTo({index})");
        copy.agree(sent);
    }
}
