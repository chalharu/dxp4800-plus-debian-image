//! Syncrepl subscription state machine (RFC 4533).
//!
//! Pure logic over decoded protocol events: the LDAP I/O in `main`
//! translates wire messages into [`Event`]s and executes the returned
//! [`Action`]s. Present completion, cookie resume points and persist
//! change detection are decided here so every transition is unit
//! tested without a directory.
//!
//! Contract with the serving shell: the initial directory state is
//! established by the startup plain-LDAP sync, NOT by this
//! subscription. Present-phase entries therefore never notify — they
//! only prove the refresh flows. Persist-phase entries always notify
//! (the shell re-reads the whole ledger and reconciles, so a notify
//! is self-healing: a spurious one costs a reconcile, a missing one
//! would linger). Failing toward notify is deliberate.

use ldap3::controls::{EntryState, SyncInfo};

/// Subscription phase: refreshing (initial present) or persisting
/// (live change watch after the present completed).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    /// Initial present running; `seen` counts present entries.
    Present { seen: u64 },
    /// Present completed; `changes` counts notified persist changes.
    Persisting { changes: u64 },
}

/// Entry kind from the Sync State control, mapped to a local enum so
/// the state machine (and its tests) never depend on the LDAP
/// crate's type derives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryKind {
    Present,
    Add,
    Modify,
    Delete,
}

impl From<&EntryState> for EntryKind {
    fn from(state: &EntryState) -> Self {
        match state {
            EntryState::Present => EntryKind::Present,
            EntryState::Add => EntryKind::Add,
            EntryState::Modify => EntryKind::Modify,
            EntryState::Delete => EntryKind::Delete,
        }
    }
}

/// Decoded protocol event feeding the state machine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// Entry carrying a Sync State control.
    Entry {
        kind: EntryKind,
        uuid: Vec<u8>,
        cookie: Option<Vec<u8>>,
    },
    /// Entry without any sync control (never expected under syncrepl).
    EntryBare,
    /// Sync Done control: the present finished (cookie for resume).
    SyncDone {
        cookie: Option<Vec<u8>>,
        refresh_deletes: bool,
    },
    /// Sync Info message that ends the present (refreshDone).
    PresentDone { cookie: Option<Vec<u8>> },
    /// Sync Info newCookie: a newer resume point outside the present end.
    NewCookie(Vec<u8>),
}

/// Side effects the caller must perform, in order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    /// A live change arrived: wake the reconciler.
    Notify,
    /// Persist the currently held cookie to the cookie file.
    SaveCookie,
    /// The initial present completed (entries counted, no notify:
    /// startup already reconciled this state).
    PresentComplete { entries: u64 },
}

/// One syncrepl subscription: phase plus the newest resume cookie.
#[derive(Clone, Debug)]
pub struct Subscriber {
    phase: Phase,
    cookie: Option<Vec<u8>>,
    /// True when subscribed with a previously stored cookie.
    resumed: bool,
}

impl Subscriber {
    /// New subscription. `cookie` is the stored resume point, if any.
    pub fn new(cookie: Option<Vec<u8>>) -> Self {
        Subscriber {
            phase: Phase::Present { seen: 0 },
            resumed: cookie.is_some(),
            cookie,
        }
    }

    /// Current phase (for logging and tests).
    pub fn phase(&self) -> Phase {
        self.phase
    }

    /// Whether this subscription resumed from a stored cookie.
    pub fn resumed(&self) -> bool {
        self.resumed
    }

    /// Newest cookie held (for persistence and logging).
    pub fn cookie(&self) -> Option<&[u8]> {
        self.cookie.as_deref()
    }

    fn set_cookie(&mut self, cookie: Option<Vec<u8>>, out: &mut Vec<Action>) {
        if cookie.is_some() {
            self.cookie = cookie;
            out.push(Action::SaveCookie);
        }
    }

    /// Feed one decoded event; returns the actions to perform in order.
    pub fn on_event(&mut self, event: Event) -> Vec<Action> {
        let mut out = Vec::new();
        match event {
            Event::NewCookie(cookie) => {
                self.cookie = Some(cookie);
                out.push(Action::SaveCookie);
            }
            Event::SyncDone { cookie, .. } => {
                let entries = match self.phase {
                    Phase::Present { seen } => seen,
                    Phase::Persisting { .. } => 0,
                };
                self.set_cookie(cookie, &mut out);
                self.phase = Phase::Persisting { changes: 0 };
                out.push(Action::PresentComplete { entries });
            }
            Event::PresentDone { cookie } => {
                let entries = match self.phase {
                    Phase::Present { seen } => seen,
                    Phase::Persisting { .. } => 0,
                };
                self.set_cookie(cookie, &mut out);
                self.phase = Phase::Persisting { changes: 0 };
                out.push(Action::PresentComplete { entries });
            }
            Event::Entry { .. } => match self.phase {
                Phase::Present { ref mut seen } => {
                    // Present entries only prove the refresh flows;
                    // startup already reconciled this state.
                    *seen += 1;
                }
                Phase::Persisting { ref mut changes } => {
                    // Any live entry (present/add/modify/delete state)
                    // is a change: wake the reconciler, which re-reads
                    // the whole ledger and heals any skew.
                    *changes += 1;
                    out.push(Action::Notify);
                }
            },
            Event::EntryBare => match self.phase {
                Phase::Present { ref mut seen } => {
                    *seen += 1;
                }
                Phase::Persisting { ref mut changes } => {
                    *changes += 1;
                    out.push(Action::Notify);
                }
            },
        }
        out
    }
}

/// Translate one ldap3 intermediate SyncInfo message into events.
/// Returns `(present_done_cookie, new_cookie)`; at most one is set.
pub fn split_sync_info(info: SyncInfo) -> (Option<Vec<u8>>, Option<Vec<u8>>) {
    match info {
        SyncInfo::NewCookie(cookie) => (None, Some(cookie)),
        SyncInfo::RefreshDelete {
            refresh_done: true,
            cookie,
            ..
        } => (cookie, None),
        SyncInfo::RefreshPresent {
            refresh_done: true,
            cookie,
            ..
        } => (cookie, None),
        // Mid-present refresh markers and id sets carry no resume
        // point the subscriber must persist; content is ignored
        // (every notify re-reads the authoritative ledger).
        SyncInfo::RefreshDelete { .. }
        | SyncInfo::RefreshPresent { .. }
        | SyncInfo::SyncIdSet { .. } => (None, None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(kind: EntryKind) -> Event {
        Event::Entry {
            kind,
            uuid: vec![0u8; 16],
            cookie: None,
        }
    }

    #[test]
    fn present_entries_never_notify() {
        let mut sub = Subscriber::new(None);
        assert_eq!(sub.phase(), Phase::Present { seen: 0 });
        assert!(!sub.resumed());
        for kind in [
            EntryKind::Present,
            EntryKind::Add,
            EntryKind::Modify,
            EntryKind::Delete,
        ] {
            assert_eq!(sub.on_event(entry(kind)), Vec::new());
        }
        assert_eq!(sub.phase(), Phase::Present { seen: 4 });
    }

    #[test]
    fn entry_kind_maps_sync_states() {
        assert_eq!(EntryKind::from(&EntryState::Present), EntryKind::Present);
        assert_eq!(EntryKind::from(&EntryState::Add), EntryKind::Add);
        assert_eq!(EntryKind::from(&EntryState::Modify), EntryKind::Modify);
        assert_eq!(EntryKind::from(&EntryState::Delete), EntryKind::Delete);
    }

    #[test]
    fn refresh_done_completes_present_with_cookie() {
        let mut sub = Subscriber::new(None);
        sub.on_event(entry(EntryKind::Present));
        sub.on_event(entry(EntryKind::Present));
        let actions = sub.on_event(Event::PresentDone {
            cookie: Some(b"cookie-1".to_vec()),
        });
        assert_eq!(
            actions,
            vec![Action::SaveCookie, Action::PresentComplete { entries: 2 }]
        );
        assert_eq!(sub.phase(), Phase::Persisting { changes: 0 });
        assert_eq!(sub.cookie(), Some(b"cookie-1".as_slice()));
    }

    #[test]
    fn sync_done_control_completes_present() {
        let mut sub = Subscriber::new(Some(b"old".to_vec()));
        assert!(sub.resumed());
        let actions = sub.on_event(Event::SyncDone {
            cookie: Some(b"new".to_vec()),
            refresh_deletes: false,
        });
        assert_eq!(
            actions,
            vec![Action::SaveCookie, Action::PresentComplete { entries: 0 }]
        );
        assert_eq!(sub.phase(), Phase::Persisting { changes: 0 });
        assert_eq!(sub.cookie(), Some(b"new".as_slice()));
    }

    #[test]
    fn persist_changes_notify() {
        let mut sub = Subscriber::new(None);
        sub.on_event(Event::PresentDone { cookie: None });
        for (i, kind) in [
            EntryKind::Add,
            EntryKind::Modify,
            EntryKind::Delete,
            EntryKind::Present,
        ]
        .into_iter()
        .enumerate()
        {
            assert_eq!(sub.on_event(entry(kind)), vec![Action::Notify]);
            assert_eq!(
                sub.phase(),
                Phase::Persisting {
                    changes: i as u64 + 1
                }
            );
        }
        // Bare entries in persist phase also notify (fail toward reconcile).
        assert_eq!(sub.on_event(Event::EntryBare), vec![Action::Notify]);
    }

    #[test]
    fn new_cookie_saves_without_phase_change() {
        let mut sub = Subscriber::new(None);
        assert_eq!(
            sub.on_event(Event::NewCookie(b"c1".to_vec())),
            vec![Action::SaveCookie]
        );
        assert_eq!(sub.phase(), Phase::Present { seen: 0 });
        assert_eq!(sub.cookie(), Some(b"c1".as_slice()));
        // New cookie during persist: saved, still persisting.
        sub.on_event(Event::PresentDone { cookie: None });
        assert_eq!(
            sub.on_event(Event::NewCookie(b"c2".to_vec())),
            vec![Action::SaveCookie]
        );
        assert_eq!(sub.phase(), Phase::Persisting { changes: 0 });
        assert_eq!(sub.cookie(), Some(b"c2".as_slice()));
    }

    #[test]
    fn present_done_without_cookie_still_completes() {
        let mut sub = Subscriber::new(None);
        sub.on_event(entry(EntryKind::Present));
        let actions = sub.on_event(Event::PresentDone { cookie: None });
        assert_eq!(actions, vec![Action::PresentComplete { entries: 1 }]);
        assert_eq!(sub.phase(), Phase::Persisting { changes: 0 });
        assert_eq!(sub.cookie(), None);
    }

    #[test]
    fn mid_present_markers_are_ignored() {
        // refreshDone=false carries no resume point and changes nothing.
        let (done, new) = split_sync_info(SyncInfo::RefreshPresent {
            refresh_done: false,
            cookie: Some(b"c".to_vec()),
        });
        assert_eq!(done, None);
        assert_eq!(new, None);
    }

    #[test]
    fn split_sync_info_routes_cookies() {
        let (done, new) = split_sync_info(SyncInfo::NewCookie(b"n".to_vec()));
        assert_eq!(done, None);
        assert_eq!(new, Some(b"n".to_vec()));
        let (done, new) = split_sync_info(SyncInfo::RefreshPresent {
            refresh_done: true,
            cookie: Some(b"d".to_vec()),
        });
        assert_eq!(done, Some(b"d".to_vec()));
        assert_eq!(new, None);
        let (done, new) = split_sync_info(SyncInfo::RefreshDelete {
            refresh_done: true,
            cookie: None,
        });
        assert_eq!(done, None);
        assert_eq!(new, None);
    }
}
