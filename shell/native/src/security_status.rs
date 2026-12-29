// SPDX-License-Identifier: MPL-2.0
//! Desktop security status client (DN-0001, DN-0004, contract org.wcos.Security1 v1.2).
//!
//! Reads `GetStatus()` on the system D-Bus, listens for `StatusChanged` and bus name owner
//! changes, and formats plain-text display lines. Never polls, never auto-starts after the first
//! login call, and treats any error, timeout, missing/mistyped key, or unknown engine state as
//! unavailable (never showing the ready text).

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::Rc;

use gtk4::gio;
use gtk4::glib;

use crate::text::clean;

pub const BUS_NAME: &str = "org.wcos.Security1";
pub const OBJECT_PATH: &str = "/org/wcos/Security1";
pub const INTERFACE: &str = "org.wcos.Security1";
pub const METHOD_GET_STATUS: &str = "GetStatus";
pub const SIGNAL_STATUS_CHANGED: &str = "StatusChanged";
pub const CALL_TIMEOUT_MS: u64 = 30_000;
const MAX_ENTRIES: usize = 8;
const MAX_NAMES: usize = 8;
pub const MAX_DISPLAY_UNIX_SECS: u64 = 253_402_300_799;

pub const MSG_STARTING: &str = "Scanner starting. Windows apps wait until it's ready.";
pub const MSG_READY: &str = "Scanner ready. Windows apps are checked before they start.";
pub const MSG_BLOCKED: &str = "Scanner problem. Windows apps can't start.";
pub const MSG_UNAVAILABLE: &str = "Security status unavailable.";
pub const MSG_BUILTIN_DEFS: &str = "Built-in definitions";
pub const MSG_OUT_OF_DATE: &str = "Out of date";
pub const MSG_AGE_UNKNOWN: &str = "Age unknown";
pub const MSG_NOTHING_DETECTED: &str = "Nothing detected so far";
pub const MSG_HISTORY_UNAVAILABLE: &str = "Detection history unavailable";
pub const MSG_OLDER_DROPPED: &str = "Some older detections aren't shown";
pub const HEADING_NOT_INSPECTED: &str = "Contents not inspected";
pub const MSG_NOT_INSPECTED_DROPPED: &str = "Only the most recent apps are shown";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EngineState {
    Starting,
    Ready,
    Blocked,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DefsSource {
    Builtin,
    Signed { created: u64, expires: u64 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DetectionRecord {
    Ok { total: u64 },
    Unavailable,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Detection {
    pub time: u64,
    pub app_id: String,
    pub names: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NotInspected {
    pub time: u64,
    pub app_id: String,
    pub formats: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecurityStatus {
    pub engine: EngineState,
    pub defs_version: String,
    pub defs_source: DefsSource,
    pub detection_record: DetectionRecord,
    pub detections: Vec<Detection>,
    pub detections_dropped: bool,
    pub not_inspected: Vec<NotInspected>,
    pub not_inspected_dropped: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum ClientState {
    #[default]
    Pending,
    Unavailable,
    Loaded(SecurityStatus),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DisplayDetection {
    pub time_text: String,
    pub app_line: String,
    pub names_line: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DisplayNotInspected {
    pub time_text: String,
    pub app_line: String,
    pub note: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NotInspectedSection {
    pub heading: String,
    pub entries: Vec<DisplayNotInspected>,
    pub dropped_note: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DisplayModel {
    pub engine_line: String,
    pub defs_line: Option<String>,
    pub detections_status: Option<String>,
    pub detections: Vec<DisplayDetection>,
    pub detections_total_note: Option<String>,
    pub detections_dropped_note: Option<String>,
    pub not_inspected: Option<NotInspectedSection>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TaskbarIndicator {
    pub label: &'static str,
    pub compact_label: &'static str,
    pub tooltip: String,
    pub accessible_name: String,
    pub attention: bool,
}

/// Pure-Rust taskbar button summary for the security status entrypoint (DN-0001).
/// Never shows the "ready" wording when unavailable, pending, starting, or blocked.
pub fn taskbar_indicator(state: &ClientState, now_unix: u64) -> TaskbarIndicator {
    match state {
        ClientState::Pending => TaskbarIndicator {
            label: "Security",
            compact_label: "Sec",
            tooltip: "Checking security status.".into(),
            accessible_name: "Security: checking status".into(),
            attention: false,
        },
        ClientState::Unavailable => TaskbarIndicator {
            label: "Security ?",
            compact_label: "Sec ?",
            tooltip: MSG_UNAVAILABLE.into(),
            accessible_name: MSG_UNAVAILABLE.into(),
            attention: true,
        },
        ClientState::Loaded(st) => match st.engine {
            EngineState::Starting => TaskbarIndicator {
                label: "Security...",
                compact_label: "Sec...",
                tooltip: MSG_STARTING.into(),
                accessible_name: MSG_STARTING.into(),
                attention: false,
            },
            EngineState::Blocked => TaskbarIndicator {
                label: "Security !",
                compact_label: "Sec !",
                tooltip: MSG_BLOCKED.into(),
                accessible_name: MSG_BLOCKED.into(),
                attention: true,
            },
            EngineState::Ready => {
                let expired = matches!(
                    st.defs_source,
                    DefsSource::Signed { expires, .. } if now_unix >= expires
                );
                let has_detections = !st.detections.is_empty()
                    || st.detections_dropped
                    || matches!(st.detection_record, DetectionRecord::Unavailable)
                    || matches!(st.detection_record, DetectionRecord::Ok { total } if total > 0);
                if expired {
                    let msg = format!("{MSG_READY} {MSG_OUT_OF_DATE}.");
                    TaskbarIndicator {
                        label: "Security !",
                        compact_label: "Sec !",
                        tooltip: msg.clone(),
                        accessible_name: msg,
                        attention: true,
                    }
                } else if has_detections {
                    TaskbarIndicator {
                        label: "Security !",
                        compact_label: "Sec !",
                        tooltip: MSG_READY.into(),
                        accessible_name: MSG_READY.into(),
                        attention: true,
                    }
                } else {
                    TaskbarIndicator {
                        label: "Security",
                        compact_label: "Sec",
                        tooltip: MSG_READY.into(),
                        accessible_name: MSG_READY.into(),
                        attention: false,
                    }
                }
            }
        },
    }
}

fn known_format_label(code: &str) -> Option<&'static str> {
    match code {
        "nsis" => Some("NSIS installer"),
        "inno" => Some("Inno Setup installer"),
        "msi" => Some("MSI installer"),
        "upx" => Some("UPX-packed program"),
        "tar" => Some("TAR archive"),
        "rar" => Some("RAR archive"),
        "iso" => Some("ISO disk image"),
        "gzip" => Some("Gzip archive"),
        "xz" => Some("XZ archive"),
        "zstd" => Some("Zstd archive"),
        _ => None,
    }
}

/// Format the DN-0004 note for one `not_inspected` entry. Unknown format codes are omitted
/// (never shown raw); when no known format is present, the brackets are omitted.
pub fn format_not_inspected_note(formats: &[String]) -> String {
    let mut known: Vec<&'static str> = Vec::new();
    for f in formats.iter().take(MAX_NAMES) {
        if let Some(label) = known_format_label(f.as_str()) {
            if !known.contains(&label) {
                known.push(label);
            }
        }
    }
    if known.is_empty() {
        "This app has packed contents we couldn't open, so they weren't checked.".into()
    } else {
        format!(
            "This app has packed contents we couldn't open ({}), so they weren't checked.",
            known.join(", ")
        )
    }
}

/// Format a Unix timestamp in seconds as UTC `YYYY-MM-DD HH:MM UTC` using pure integer arithmetic.
pub fn format_unix_time(unix_secs: u64) -> String {
    let clamped = unix_secs.min(MAX_DISPLAY_UNIX_SECS);
    let secs_of_day = clamped % 86_400;
    let days = (clamped / 86_400) as i64;
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    // Howard Hinnant's civil_from_days algorithm (public domain).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = y + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02} {hour:02}:{minute:02} UTC")
}

fn app_name_line(app_id: &str) -> String {
    format!("App name: \"{}\"", clean(app_id, 128))
}

impl DisplayModel {
    pub fn from_state(state: &ClientState, now_unix: u64) -> DisplayModel {
        match state {
            ClientState::Pending => DisplayModel {
                engine_line: MSG_STARTING.into(),
                defs_line: None,
                detections_status: None,
                detections: Vec::new(),
                detections_total_note: None,
                detections_dropped_note: None,
                not_inspected: None,
            },
            ClientState::Unavailable => DisplayModel {
                engine_line: MSG_UNAVAILABLE.into(),
                defs_line: None,
                detections_status: None,
                detections: Vec::new(),
                detections_total_note: None,
                detections_dropped_note: None,
                not_inspected: None,
            },
            ClientState::Loaded(status) => {
                let engine_line = match status.engine {
                    EngineState::Starting => MSG_STARTING,
                    EngineState::Ready => MSG_READY,
                    EngineState::Blocked => MSG_BLOCKED,
                }
                .into();

                let defs_line = Some(match status.defs_source {
                    DefsSource::Builtin => MSG_BUILTIN_DEFS.into(),
                    DefsSource::Signed { created, expires } => {
                        if now_unix >= expires {
                            MSG_OUT_OF_DATE.into()
                        } else if created > now_unix {
                            MSG_AGE_UNKNOWN.into()
                        } else {
                            let days = (now_unix - created) / 86_400;
                            if days == 1 {
                                "Updated 1 day ago".into()
                            } else {
                                format!("Updated {days} days ago")
                            }
                        }
                    }
                });

                let (detections_status, detections, detections_total_note, detections_dropped_note) =
                    match status.detection_record {
                        DetectionRecord::Unavailable => {
                            (Some(MSG_HISTORY_UNAVAILABLE.into()), Vec::new(), None, None)
                        }
                        DetectionRecord::Ok { total } => {
                            if total == 0
                                && !status.detections_dropped
                                && status.detections.is_empty()
                            {
                                (Some(MSG_NOTHING_DETECTED.into()), Vec::new(), None, None)
                            } else {
                                let items: Vec<DisplayDetection> = status
                                    .detections
                                    .iter()
                                    .map(|d| DisplayDetection {
                                        time_text: format_unix_time(d.time),
                                        app_line: app_name_line(&d.app_id),
                                        names_line: d
                                            .names
                                            .iter()
                                            .map(|n| clean(n, 128))
                                            .collect::<Vec<_>>()
                                            .join(", "),
                                    })
                                    .collect();
                                let total_note = (total > items.len() as u64)
                                    .then(|| format!("{total} detections in total"));
                                let dropped_note =
                                    status.detections_dropped.then(|| MSG_OLDER_DROPPED.into());
                                (None, items, total_note, dropped_note)
                            }
                        }
                    };

                // DN-0004: empty list or missing key shows nothing; never "fully inspected" or "safe".
                let not_inspected = if status.not_inspected.is_empty() {
                    None
                } else {
                    Some(NotInspectedSection {
                        heading: HEADING_NOT_INSPECTED.into(),
                        entries: status
                            .not_inspected
                            .iter()
                            .map(|e| DisplayNotInspected {
                                time_text: format_unix_time(e.time),
                                app_line: app_name_line(&e.app_id),
                                note: format_not_inspected_note(&e.formats),
                            })
                            .collect(),
                        dropped_note: status
                            .not_inspected_dropped
                            .then(|| MSG_NOT_INSPECTED_DROPPED.into()),
                    })
                };

                DisplayModel {
                    engine_line,
                    defs_line,
                    detections_status,
                    detections,
                    detections_total_note,
                    detections_dropped_note,
                    not_inspected,
                }
            }
        }
    }
}

fn dict_from_variant(v: &glib::Variant) -> Option<HashMap<String, glib::Variant>> {
    if v.type_().as_str() != "a{sv}" {
        return None;
    }
    let mut map = HashMap::new();
    for i in 0..v.n_children() {
        let entry = v.child_value(i);
        if entry.n_children() != 2 {
            return None;
        }
        let key: String = entry.child_value(0).get()?;
        let val = entry.child_value(1).as_variant()?;
        map.insert(key, val);
    }
    Some(map)
}

fn get_string(map: &HashMap<String, glib::Variant>, key: &str) -> Option<String> {
    let v = map.get(key)?;
    if v.type_().as_str() != "s" {
        return None;
    }
    v.get::<String>()
}

fn get_u64(map: &HashMap<String, glib::Variant>, key: &str) -> Option<u64> {
    let v = map.get(key)?;
    if v.type_().as_str() != "t" {
        return None;
    }
    v.get::<u64>()
}

fn get_bool(map: &HashMap<String, glib::Variant>, key: &str) -> Option<bool> {
    let v = map.get(key)?;
    if v.type_().as_str() != "b" {
        return None;
    }
    v.get::<bool>()
}

fn get_string_array(map: &HashMap<String, glib::Variant>, key: &str) -> Option<Vec<String>> {
    let v = map.get(key)?;
    if v.type_().as_str() != "as" || v.n_children() > MAX_NAMES {
        return None;
    }
    let mut out = Vec::with_capacity(v.n_children());
    for i in 0..v.n_children() {
        out.push(v.child_value(i).get::<String>()?);
    }
    Some(out)
}

fn parse_detections(v: &glib::Variant) -> Option<Vec<Detection>> {
    if v.type_().as_str() != "aa{sv}" {
        return None;
    }
    if v.n_children() > MAX_ENTRIES {
        return None;
    }
    let mut out = Vec::with_capacity(v.n_children());
    for i in 0..v.n_children() {
        let entry = dict_from_variant(&v.child_value(i))?;
        let time = get_u64(&entry, "time")?;
        let app_id = clean(&get_string(&entry, "app_id")?, 128);
        let names = get_string_array(&entry, "names")?;
        if names.len() > MAX_NAMES {
            return None;
        }
        let names = names.into_iter().map(|n| clean(&n, 128)).collect();
        out.push(Detection {
            time,
            app_id,
            names,
        });
    }
    Some(out)
}

fn parse_not_inspected(v: &glib::Variant) -> Option<Vec<NotInspected>> {
    if v.type_().as_str() != "aa{sv}" {
        return None;
    }
    if v.n_children() > MAX_ENTRIES {
        return None;
    }
    let mut out = Vec::with_capacity(v.n_children());
    for i in 0..v.n_children() {
        let entry = dict_from_variant(&v.child_value(i))?;
        let time = get_u64(&entry, "time")?;
        let app_id = clean(&get_string(&entry, "app_id")?, 128);
        let formats = get_string_array(&entry, "formats")?;
        if formats.len() > MAX_NAMES {
            return None;
        }
        let formats = formats.into_iter().map(|f| clean(&f, 64)).collect();
        out.push(NotInspected {
            time,
            app_id,
            formats,
        });
    }
    Some(out)
}

/// Strictly parse a D-Bus `GetStatus()` reply (`(a{sv},)` or `a{sv}`).
/// Any missing/mistyped required field, unknown enum value, or invariant violation returns `None`.
/// Extra unknown keys are ignored (F9).
pub fn parse_variant(reply: &glib::Variant) -> Option<SecurityStatus> {
    let dict_variant = match reply.type_().as_str() {
        "(a{sv})" => {
            if reply.n_children() != 1 {
                return None;
            }
            reply.child_value(0)
        }
        "a{sv}" => reply.clone(),
        _ => return None,
    };
    let map = dict_from_variant(&dict_variant)?;

    let engine = match get_string(&map, "engine")?.as_str() {
        "starting" => EngineState::Starting,
        "ready" => EngineState::Ready,
        "blocked" => EngineState::Blocked,
        _ => return None,
    };

    let defs_version = clean(&get_string(&map, "defs_version")?, 128);

    let defs_source = match get_string(&map, "defs_source")?.as_str() {
        "builtin" => {
            if map.contains_key("defs_created") || map.contains_key("defs_expires") {
                return None;
            }
            DefsSource::Builtin
        }
        "signed" => {
            let created = get_u64(&map, "defs_created")?;
            let expires = get_u64(&map, "defs_expires")?;
            DefsSource::Signed { created, expires }
        }
        _ => return None,
    };

    let detections = parse_detections(map.get("detections")?)?;
    let detections_dropped = get_bool(&map, "detections_dropped")?;

    let detection_record = match get_string(&map, "detection_record")?.as_str() {
        "ok" => {
            let total = get_u64(&map, "detections_total")?;
            if total < detections.len() as u64 {
                return None;
            }
            DetectionRecord::Ok { total }
        }
        "unavailable" => {
            if map.contains_key("detections_total") {
                return None;
            }
            DetectionRecord::Unavailable
        }
        _ => return None,
    };

    // Contract 1.2 keys (optional for 1.1 compatibility; if present must be well-formed).
    let not_inspected = match map.get("not_inspected") {
        Some(v) => parse_not_inspected(v)?,
        None => Vec::new(),
    };
    let not_inspected_dropped = match map.get("not_inspected_dropped") {
        Some(_) => get_bool(&map, "not_inspected_dropped")?,
        None => false,
    };

    Some(SecurityStatus {
        engine,
        defs_version,
        defs_source,
        detection_record,
        detections,
        detections_dropped,
        not_inspected,
        not_inspected_dropped,
    })
}

/// Deterministic protocol tracker for DN-0001: handles call sequencing (F10), broker disappearance
/// (F2, F17), and the 30-second reply deadline (F4) with a stand-in clock.
#[derive(Debug, Default)]
pub struct StatusTracker {
    state: ClientState,
    broker_present: bool,
    latest_seq: u64,
    min_valid_seq: u64,
    in_flight_deadline_ms: Option<(u64, u64)>,
}

impl StatusTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn state(&self) -> &ClientState {
        &self.state
    }

    pub fn begin_call(&mut self, now_ms: u64) -> u64 {
        self.latest_seq += 1;
        let seq = self.latest_seq;
        self.in_flight_deadline_ms = Some((seq, now_ms.saturating_add(CALL_TIMEOUT_MS)));
        seq
    }

    pub fn on_reply(&mut self, seq: u64, reply: Result<&glib::Variant, &str>) -> bool {
        if seq < self.min_valid_seq || seq != self.latest_seq {
            return false;
        }
        if self.in_flight_deadline_ms.is_some_and(|(s, _)| s == seq) {
            self.in_flight_deadline_ms = None;
        }
        self.state = match reply.ok().and_then(parse_variant) {
            Some(status) => {
                self.broker_present = true;
                ClientState::Loaded(status)
            }
            None => ClientState::Unavailable,
        };
        true
    }

    /// Bus name lost its owner: clear old status immediately, invalidate any in-flight call, and
    /// never call again until an owner appears (F2, F17).
    pub fn on_name_vanished(&mut self) -> bool {
        self.broker_present = false;
        self.min_valid_seq = self.latest_seq + 1;
        self.in_flight_deadline_ms = None;
        let changed = self.state != ClientState::Unavailable;
        self.state = ClientState::Unavailable;
        changed
    }

    /// Bus name gained an owner: caller should issue `GetStatus` with `NO_AUTO_START`.
    pub fn on_name_appeared(&mut self) -> bool {
        self.broker_present = true;
        true
    }

    /// `StatusChanged` signal received: caller should issue `GetStatus` with `NO_AUTO_START`
    /// only if the broker is currently present.
    pub fn on_status_changed(&self) -> bool {
        self.broker_present
    }

    /// Stand-in clock tick for the 30-second reply deadline (F4).
    #[allow(dead_code)]
    pub fn on_tick(&mut self, now_ms: u64) -> bool {
        if let Some((seq, deadline)) = self.in_flight_deadline_ms {
            if now_ms >= deadline {
                self.in_flight_deadline_ms = None;
                self.min_valid_seq = self.min_valid_seq.max(seq + 1);
                let changed = self.state != ClientState::Unavailable;
                self.state = ClientState::Unavailable;
                return changed;
            }
        }
        false
    }
}

/// Live D-Bus client for `org.wcos.Security1`.
/// Calls `GetStatus` once at start (allowing auto-start once), and afterwards only on
/// `StatusChanged` or name-owner appearance with `DBusCallFlags::NO_AUTO_START`. Never polls.
type ChangeCallback = Box<dyn Fn(&ClientState)>;

pub struct SecurityClient {
    conn: Option<gio::DBusConnection>,
    tracker: Rc<RefCell<StatusTracker>>,
    on_change: Rc<RefCell<Vec<ChangeCallback>>>,
    started_once: Cell<bool>,
    _signal: RefCell<Option<gio::SignalSubscription>>,
}

impl SecurityClient {
    /// Connect to the system D-Bus, falling back to `ClientState::Unavailable` if no system bus
    /// exists (for example, in a headless test session). Never opens any network socket.
    pub fn connect_system() -> Rc<Self> {
        match gio::bus_get_sync(gio::BusType::System, gio::Cancellable::NONE) {
            Ok(conn) => Self::connect(conn),
            Err(_) => Self::unavailable(),
        }
    }

    pub fn unavailable() -> Rc<Self> {
        let mut tracker = StatusTracker::new();
        tracker.on_name_vanished();
        Rc::new(Self {
            conn: None,
            tracker: Rc::new(RefCell::new(tracker)),
            on_change: Rc::new(RefCell::new(Vec::new())),
            started_once: Cell::new(true),
            _signal: RefCell::new(None),
        })
    }

    pub fn connect(conn: gio::DBusConnection) -> Rc<Self> {
        let client = Rc::new(Self {
            conn: Some(conn),
            tracker: Rc::new(RefCell::new(StatusTracker::new())),
            on_change: Rc::new(RefCell::new(Vec::new())),
            started_once: Cell::new(false),
            _signal: RefCell::new(None),
        });

        let Some(conn_ref) = client.conn.as_ref() else {
            return client;
        };

        let c_sig = Rc::downgrade(&client);
        let sig_id = conn_ref.subscribe_to_signal(
            Some(BUS_NAME),
            Some(INTERFACE),
            Some(SIGNAL_STATUS_CHANGED),
            Some(OBJECT_PATH),
            None,
            gio::DBusSignalFlags::NONE,
            move |_sig| {
                if let Some(c) = c_sig.upgrade() {
                    if c.tracker.borrow().on_status_changed() {
                        c.fetch(false);
                    }
                }
            },
        );
        *client._signal.borrow_mut() = Some(sig_id);

        let c_appear = Rc::downgrade(&client);
        let c_vanish = Rc::downgrade(&client);
        let _watch_id = gio::bus_watch_name_on_connection(
            conn_ref,
            BUS_NAME,
            gio::BusNameWatcherFlags::NONE,
            move |_conn, _name, _owner| {
                if let Some(c) = c_appear.upgrade() {
                    if c.tracker.borrow_mut().on_name_appeared() {
                        c.fetch(false);
                    }
                }
            },
            move |_conn, _name| {
                if let Some(c) = c_vanish.upgrade() {
                    // On initial attach before our first login call finishes, only clear once
                    // we have already started or seen the broker.
                    if c.started_once.get() && c.tracker.borrow_mut().on_name_vanished() {
                        c.notify();
                    }
                }
            },
        );

        client
    }

    pub fn add_on_change(&self, f: impl Fn(&ClientState) + 'static) {
        self.on_change.borrow_mut().push(Box::new(f));
    }

    pub fn state(&self) -> ClientState {
        self.tracker.borrow().state().clone()
    }

    /// Perform the single login-time `GetStatus` call (which may auto-start the broker once).
    pub fn start(self: &Rc<Self>) {
        if self.conn.is_some() && !self.started_once.replace(true) {
            self.fetch(true);
        }
    }

    fn notify(&self) {
        let state = self.tracker.borrow().state().clone();
        for cb in self.on_change.borrow().iter() {
            cb(&state);
        }
    }

    fn fetch(self: &Rc<Self>, allow_auto_start: bool) {
        let Some(conn) = self.conn.as_ref() else {
            return;
        };
        let seq = self.tracker.borrow_mut().begin_call(0);
        let flags = if allow_auto_start {
            gio::DBusCallFlags::NONE
        } else {
            gio::DBusCallFlags::NO_AUTO_START
        };
        let weak = Rc::downgrade(self);
        conn.call(
            Some(BUS_NAME),
            OBJECT_PATH,
            INTERFACE,
            METHOD_GET_STATUS,
            None,
            None,
            flags,
            i32::try_from(CALL_TIMEOUT_MS).unwrap_or(i32::MAX),
            gio::Cancellable::NONE,
            move |res| {
                if let Some(c) = weak.upgrade() {
                    let changed = match res {
                        Ok(variant) => c.tracker.borrow_mut().on_reply(seq, Ok(&variant)),
                        Err(e) => {
                            let msg = e.to_string();
                            c.tracker.borrow_mut().on_reply(seq, Err(&msg))
                        }
                    };
                    if changed {
                        c.notify();
                    }
                }
            },
        );
    }
}

// BEGIN optional diagnostics reader
pub mod optional_diagnostics {
    //! Pure-Rust, fail-closed reader for optional `firewall_live` and
    //! `hardware_diagnostics` sections inside Security Center `status.json`.
    //!
    //! When a section is omitted from `status.json` (and no matching top-level
    //! reason is present), its field is `None` so default Security Center
    //! rendering stays unchanged. Missing, stale, inconsistent, or malformed
    //! fields fail closed to `UNKNOWN`.

    use crate::json::Value;
    use std::collections::BTreeSet;

    const MAX_COUNT: i64 = i32::MAX as i64;
    const MAX_UNRECOGNIZED_CPU: i64 = 128;

    pub const FIREWALL_HEADING: &str = "Loaded firewall (read-only)";
    pub const HARDWARE_HEADING: &str = "Hardware security diagnostics (read-only)";
    pub const PACK_HEADING: &str = "Compiled rule pack (read-only)";

    pub const FIREWALL_INVALID: &str =
        "Loaded firewall status is unknown because the diagnostic data is invalid or incomplete.";
    pub const HARDWARE_INVALID: &str =
        "Hardware security diagnostics are unknown because the diagnostic data is invalid or incomplete.";
    pub const PACK_INVALID: &str =
        "Compiled rule pack status is unknown because the diagnostic data is invalid or incomplete.";
    const MAX_PACK_BYTES: i64 = 128 * 1024 * 1024;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Severity {
        Pass,
        Warn,
        Unknown,
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Section {
        pub heading: &'static str,
        pub badge: &'static str,
        pub severity: Severity,
        pub lines: Vec<String>,
    }

    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    pub struct Report {
        pub firewall_live: Option<Section>,
        pub hardware_diagnostics: Option<Section>,
        pub pack_status: Option<Section>,
    }

    fn get<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
        match v {
            Value::Obj(fields) => fields.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    fn ensure(ok: bool) -> Result<(), ()> {
        if ok {
            Ok(())
        } else {
            Err(())
        }
    }

    fn string<'a>(v: &'a Value, key: &str) -> Result<&'a str, ()> {
        match get(v, key) {
            Some(Value::Str(s)) => Ok(s.as_str()),
            _ => Err(()),
        }
    }

    fn nonneg(v: &Value, key: &str, max: i64) -> Result<i64, ()> {
        match get(v, key) {
            Some(Value::Int(Some(n))) if *n >= 0 && *n <= max => Ok(*n),
            _ => Err(()),
        }
    }

    fn validate_root(root: &Value) -> Result<(&str, BTreeSet<&str>), ()> {
        ensure(string(root, "schema")? == "wcos.security_center.status.v1")?;
        ensure(matches!(
            get(root, "schema_version"),
            Some(Value::Int(Some(1)))
        ))?;
        ensure(matches!(
            get(root, "telemetry_enabled"),
            Some(Value::Bool(false))
        ))?;
        ensure(matches!(get(root, "network_io"), Some(Value::Bool(false))))?;
        let overall = string(root, "overall")?;
        ensure(matches!(overall, "protected" | "attention" | "degraded"))?;
        let reasons_val = match get(root, "reasons") {
            Some(Value::Arr(items)) => items,
            _ => return Err(()),
        };
        let mut reasons = BTreeSet::new();
        for item in reasons_val {
            match item {
                Value::Str(s) => {
                    reasons.insert(s.as_str());
                }
                _ => return Err(()),
            }
        }
        Ok((overall, reasons))
    }

    fn has_reason_prefix(root: &Value, prefix: &str) -> bool {
        matches!(
            get(root, "reasons"),
            Some(Value::Arr(items)) if items
                .iter()
                .any(|item| matches!(item, Value::Str(s) if s.starts_with(prefix)))
        )
    }

    fn firewall_unknown_reason_text(reason: &str) -> Option<&'static str> {
        match reason {
            "permission_denied" => {
                Some("Permission was denied while reading loaded firewall rules.")
            }
            "rules_unreadable" => Some("Loaded firewall rules could not be read."),
            "rules_unrecognized" => Some("Loaded firewall rules could not be recognized."),
            "policy_unavailable" => Some("The saved firewall policy is unavailable."),
            "expected_rules_unavailable" => {
                Some("Expected firewall rules could not be derived from the saved policy.")
            }
            "firewall_module_unavailable" => Some("The firewall diagnostic module is unavailable."),
            "diagnostic_unavailable" => Some("The firewall diagnostic is currently unavailable."),
            "collector_missing" => Some("No collected firewall result was found."),
            "collector_stale" => {
                Some("The collected firewall result is stale or from another boot.")
            }
            "collector_malformed" => Some("The collected firewall result is malformed."),
            "collector_untrusted" => {
                Some("The collected firewall result failed permission or ownership checks.")
            }
            _ => None,
        }
    }

    fn firewall_unknown_section(detail: Option<&'static str>) -> Section {
        Section {
            heading: FIREWALL_HEADING,
            badge: "UNKNOWN",
            severity: Severity::Unknown,
            lines: vec![
                "Status: UNKNOWN — Loaded firewall status is unknown.".into(),
                detail.unwrap_or(FIREWALL_INVALID).into(),
            ],
        }
    }

    struct FirewallCounts {
        expected_rules: i64,
        loaded_rules: i64,
        missing_rules: i64,
        changed_rules: i64,
        extra_rules: i64,
        missing_chains: i64,
        changed_chains: i64,
        extra_chains: i64,
        extra_object_lines: i64,
    }

    fn parse_firewall_counts(v: &Value) -> Result<FirewallCounts, ()> {
        let fields = match v {
            Value::Obj(fields) => fields,
            _ => return Err(()),
        };
        ensure(fields.len() == 9)?;
        Ok(FirewallCounts {
            expected_rules: nonneg(v, "expected_rules", MAX_COUNT)?,
            loaded_rules: nonneg(v, "loaded_rules", MAX_COUNT)?,
            missing_rules: nonneg(v, "missing_rules", MAX_COUNT)?,
            changed_rules: nonneg(v, "changed_rules", MAX_COUNT)?,
            extra_rules: nonneg(v, "extra_rules", MAX_COUNT)?,
            missing_chains: nonneg(v, "missing_chains", MAX_COUNT)?,
            changed_chains: nonneg(v, "changed_chains", MAX_COUNT)?,
            extra_chains: nonneg(v, "extra_chains", MAX_COUNT)?,
            extra_object_lines: nonneg(v, "extra_object_lines", MAX_COUNT)?,
        })
    }

    fn parse_firewall_live(root: &Value, fw: &Value) -> Result<Section, ()> {
        let (overall, reasons) = validate_root(root)?;
        let fields = match fw {
            Value::Obj(fields) => fields,
            _ => return Err(()),
        };
        for (k, _) in fields {
            ensure(matches!(
                k.as_str(),
                "schema" | "status" | "state" | "reason" | "counts"
            ))?;
        }
        ensure(string(fw, "schema")? == "wcos.security_firewall_live.v1")?;
        let state = string(fw, "state")?;
        let status = string(fw, "status")?;
        let reason = string(fw, "reason")?;

        let counts = match get(fw, "counts") {
            Some(c) => Some(parse_firewall_counts(c)?),
            None => None,
        };

        let fw_reasons: Vec<&str> = reasons
            .iter()
            .copied()
            .filter(|r| r.starts_with("firewall_live_"))
            .collect();

        match state {
            "matching" => {
                ensure(status == "pass")?;
                ensure(reason == "policy_matches")?;
                ensure(fw_reasons.is_empty())?;
                let c = counts.ok_or(())?;
                ensure(
                    c.expected_rules == c.loaded_rules
                        && c.missing_rules == 0
                        && c.changed_rules == 0
                        && c.extra_rules == 0
                        && c.missing_chains == 0
                        && c.changed_chains == 0
                        && c.extra_chains == 0
                        && c.extra_object_lines == 0,
                )?;
                Ok(Section {
                    heading: FIREWALL_HEADING,
                    badge: "PASS",
                    severity: Severity::Pass,
                    lines: vec![
                        "Status: PASS — Loaded firewall matches the saved policy.".into(),
                        format!(
                            "Rules: {} of {} expected rules loaded.",
                            c.loaded_rules, c.expected_rules
                        ),
                    ],
                })
            }
            "fallback" => {
                ensure(status == "warn")?;
                let summary = match reason {
                    "builtin_fallback" => {
                        "Status: WARN — Built-in fallback firewall rules are active."
                    }
                    "last_resort_fallback" => {
                        "Status: WARN — Last-resort fallback firewall rules are active."
                    }
                    _ => return Err(()),
                };
                ensure(
                    fw_reasons == ["firewall_live_fallback"]
                        && matches!(overall, "attention" | "degraded"),
                )?;
                let mut lines = vec![summary.into()];
                if let Some(c) = counts {
                    lines.push(format!(
                        "Rules: {} loaded ({} expected).",
                        c.loaded_rules, c.expected_rules
                    ));
                }
                Ok(Section {
                    heading: FIREWALL_HEADING,
                    badge: "WARN",
                    severity: Severity::Warn,
                    lines,
                })
            }
            "missing" => {
                ensure(status == "warn")?;
                let summary = match reason {
                    "table_missing" => "Status: WARN — The WCOS firewall table is not loaded.",
                    "rules_missing" => "Status: WARN — Some expected firewall rules are missing.",
                    _ => return Err(()),
                };
                ensure(fw_reasons == ["firewall_live_missing"] && overall == "degraded")?;
                let mut lines = vec![summary.into()];
                if let Some(c) = counts {
                    lines.push(format!(
                        "Rules: {} of {} expected ({} missing, {} changed, {} extra).",
                        c.loaded_rules,
                        c.expected_rules,
                        c.missing_rules,
                        c.changed_rules,
                        c.extra_rules
                    ));
                    if c.missing_chains > 0
                        || c.changed_chains > 0
                        || c.extra_chains > 0
                        || c.extra_object_lines > 0
                    {
                        lines.push(format!(
                            "Chains and objects: {} missing chains, {} changed chains, {} extra chains, {} extra objects.",
                            c.missing_chains, c.changed_chains, c.extra_chains, c.extra_object_lines
                        ));
                    }
                }
                Ok(Section {
                    heading: FIREWALL_HEADING,
                    badge: "WARN",
                    severity: Severity::Warn,
                    lines,
                })
            }
            "changed" => {
                ensure(status == "warn")?;
                ensure(reason == "rules_changed")?;
                ensure(fw_reasons == ["firewall_live_changed"] && overall == "degraded")?;
                let mut lines = vec![
                    "Status: WARN — Loaded firewall rules differ from the saved policy.".into(),
                ];
                if let Some(c) = counts {
                    lines.push(format!(
                        "Rules: {} of {} expected ({} missing, {} changed, {} extra).",
                        c.loaded_rules,
                        c.expected_rules,
                        c.missing_rules,
                        c.changed_rules,
                        c.extra_rules
                    ));
                    if c.missing_chains > 0
                        || c.changed_chains > 0
                        || c.extra_chains > 0
                        || c.extra_object_lines > 0
                    {
                        lines.push(format!(
                            "Chains and objects: {} missing chains, {} changed chains, {} extra chains, {} extra objects.",
                            c.missing_chains, c.changed_chains, c.extra_chains, c.extra_object_lines
                        ));
                    }
                }
                Ok(Section {
                    heading: FIREWALL_HEADING,
                    badge: "WARN",
                    severity: Severity::Warn,
                    lines,
                })
            }
            "unknown" => {
                ensure(status == "unknown")?;
                ensure(counts.is_none())?;
                let detail = firewall_unknown_reason_text(reason).ok_or(())?;
                ensure(fw_reasons == ["firewall_live_unknown"] && overall == "degraded")?;
                Ok(firewall_unknown_section(Some(detail)))
            }
            _ => Err(()),
        }
    }

    fn hw_reason_text(reason: &str) -> Option<&'static str> {
        match reason {
            "missing" => Some("Diagnostic file is missing."),
            "unreadable" => Some("Diagnostic file could not be read."),
            "invalid" => Some("Diagnostic value was invalid."),
            "incomplete" => Some("Diagnostic data was incomplete."),
            "too_many_entries" => Some("Too many entries were present to inspect safely."),
            "hardware_module_unavailable" => {
                Some("The hardware diagnostics module is unavailable.")
            }
            "diagnostic_unavailable" => {
                Some("Hardware security diagnostics are currently unavailable.")
            }
            _ => None,
        }
    }

    fn hw_check_meta(id: &str) -> Option<&'static str> {
        match id {
            "address_space_randomization" => Some("Address-space randomization"),
            "kernel_pointer_restriction" => Some("Kernel pointer restriction"),
            "ptrace_restriction" => Some("Process tracing (ptrace) restriction"),
            "kernel_lockdown" => Some("Kernel lockdown"),
            "cpu_vulnerabilities" => Some("CPU mitigations"),
            _ => None,
        }
    }

    fn hw_value_label(id: &str, status: &str, value: &str) -> Option<&'static str> {
        match (id, status, value) {
            ("address_space_randomization", "pass", "full") => Some("Full"),
            ("address_space_randomization", "warn", "disabled") => Some("Disabled"),
            ("address_space_randomization", "warn", "partial") => Some("Partial"),
            ("address_space_randomization", "unknown", "unknown") => Some("Unknown"),

            ("kernel_pointer_restriction", "pass", "restricted") => Some("Restricted"),
            ("kernel_pointer_restriction", "pass", "hidden") => Some("Hidden"),
            ("kernel_pointer_restriction", "warn", "unrestricted") => Some("Unrestricted"),
            ("kernel_pointer_restriction", "unknown", "unknown") => Some("Unknown"),

            ("ptrace_restriction", "pass", "restricted") => Some("Restricted"),
            ("ptrace_restriction", "pass", "admin_only") => Some("Admin only"),
            ("ptrace_restriction", "pass", "no_attach") => Some("No attach"),
            ("ptrace_restriction", "warn", "classic") => Some("Classic permissions only"),
            ("ptrace_restriction", "unknown", "unknown") => Some("Unknown"),

            ("kernel_lockdown", "pass", "integrity") => Some("Integrity"),
            ("kernel_lockdown", "pass", "confidentiality") => Some("Confidentiality"),
            ("kernel_lockdown", "warn", "none") => Some("None"),
            ("kernel_lockdown", "unknown", "unknown") => Some("Unknown"),

            ("cpu_vulnerabilities", "pass", "mitigated") => Some("Mitigated"),
            ("cpu_vulnerabilities", "pass", "not_affected") => Some("Not affected"),
            ("cpu_vulnerabilities", "warn", "vulnerable") => Some("Vulnerable"),
            ("cpu_vulnerabilities", "unknown", "unknown") => Some("Unknown"),

            _ => None,
        }
    }

    fn is_known_cpu_vuln(name: &str) -> bool {
        matches!(
            name,
            "gather_data_sampling"
                | "ghostwrite"
                | "indirect_target_selection"
                | "itlb_multihit"
                | "l1tf"
                | "mds"
                | "meltdown"
                | "mmio_stale_data"
                | "old_microcode"
                | "reg_file_data_sampling"
                | "retbleed"
                | "spec_rstack_overflow"
                | "spec_store_bypass"
                | "spectre_v1"
                | "spectre_v2"
                | "spectre_v2_user"
                | "srbds"
                | "tsa"
                | "tsx_async_abort"
                | "vmscape"
        )
    }

    fn hardware_unknown_section(detail: Option<&'static str>) -> Section {
        Section {
            heading: HARDWARE_HEADING,
            badge: "UNKNOWN",
            severity: Severity::Unknown,
            lines: vec![
                "Status: UNKNOWN — Hardware security diagnostics are unknown.".into(),
                detail.unwrap_or(HARDWARE_INVALID).into(),
            ],
        }
    }

    const ORDERED_HW_IDS: [&str; 5] = [
        "address_space_randomization",
        "kernel_pointer_restriction",
        "ptrace_restriction",
        "kernel_lockdown",
        "cpu_vulnerabilities",
    ];

    fn parse_hardware_diagnostics(root: &Value, hw: &Value) -> Result<Section, ()> {
        let (overall, reasons) = validate_root(root)?;
        let fields = match hw {
            Value::Obj(fields) => fields,
            _ => return Err(()),
        };
        for (k, _) in fields {
            ensure(matches!(
                k.as_str(),
                "schema" | "status" | "checks" | "counts" | "reason"
            ))?;
        }
        ensure(string(hw, "schema")? == "wcos.security_hardware_diagnostics.v1")?;
        let status = string(hw, "status")?;
        ensure(matches!(status, "pass" | "warn" | "unknown"))?;

        let counts_val = get(hw, "counts").ok_or(())?;
        let counts_fields = match counts_val {
            Value::Obj(f) => f,
            _ => return Err(()),
        };
        ensure(counts_fields.len() == 3)?;
        let pass_count = nonneg(counts_val, "pass", 5)?;
        let warn_count = nonneg(counts_val, "warn", 5)?;
        let unknown_count = nonneg(counts_val, "unknown", 5)?;

        let checks_raw = match get(hw, "checks") {
            Some(Value::Arr(items)) => items,
            _ => return Err(()),
        };

        let hw_reasons: Vec<&str> = reasons
            .iter()
            .copied()
            .filter(|r| r.starts_with("hardware_diagnostics_"))
            .collect();

        if checks_raw.is_empty() {
            ensure(status == "unknown")?;
            ensure(pass_count == 0 && warn_count == 0 && unknown_count == 0)?;
            let reason = string(hw, "reason")?;
            let detail = hw_reason_text(reason).ok_or(())?;
            ensure(
                hw_reasons == ["hardware_diagnostics_unknown"]
                    && matches!(overall, "attention" | "degraded"),
            )?;
            return Ok(hardware_unknown_section(Some(detail)));
        }

        ensure(get(hw, "reason").is_none())?;
        ensure(checks_raw.len() == ORDERED_HW_IDS.len())?;

        let mut seen_ids = BTreeSet::new();
        let mut computed_pass = 0i64;
        let mut computed_warn = 0i64;
        let mut computed_unknown = 0i64;
        let mut row_by_id: Vec<(&str, String)> = Vec::with_capacity(ORDERED_HW_IDS.len());
        let mut cpu_detail_lines: Vec<String> = Vec::new();

        for item in checks_raw {
            let item_fields = match item {
                Value::Obj(f) => f,
                _ => return Err(()),
            };
            let id = string(item, "id")?;
            let title = hw_check_meta(id).ok_or(())?;
            ensure(seen_ids.insert(id))?;
            for (k, _) in item_fields {
                let allowed = match k.as_str() {
                    "id" | "status" | "value" | "reason" => true,
                    "vulnerabilities" | "unrecognized_count" => id == "cpu_vulnerabilities",
                    _ => false,
                };
                ensure(allowed)?;
            }
            let st = string(item, "status")?;
            let val = string(item, "value")?;
            let val_label = hw_value_label(id, st, val).ok_or(())?;
            let badge = match st {
                "pass" => {
                    computed_pass += 1;
                    "PASS"
                }
                "warn" => {
                    computed_warn += 1;
                    "WARN"
                }
                "unknown" => {
                    computed_unknown += 1;
                    "UNKNOWN"
                }
                _ => return Err(()),
            };
            let reason_note = match get(item, "reason") {
                Some(Value::Str(r)) => Some(hw_reason_text(r.as_str()).ok_or(())?),
                Some(_) => return Err(()),
                None => None,
            };

            let line = match reason_note {
                Some(note) => format!("{title}: {val_label} ({badge}) — {note}"),
                None => format!("{title}: {val_label} ({badge})"),
            };
            row_by_id.push((id, line));

            if id == "cpu_vulnerabilities" {
                if let Some(vulns_val) = get(item, "vulnerabilities") {
                    let vulns_arr = match vulns_val {
                        Value::Arr(a) => a,
                        _ => return Err(()),
                    };
                    ensure(vulns_arr.len() <= 20)?;
                    let unrec = match get(item, "unrecognized_count") {
                        Some(_) => nonneg(item, "unrecognized_count", MAX_UNRECOGNIZED_CPU)?,
                        None => 0,
                    };
                    let mut seen_vulns = BTreeSet::new();
                    let mut vulnerable_names = Vec::new();
                    let mut unknown_names = Vec::new();
                    for v in vulns_arr {
                        let v_fields = match v {
                            Value::Obj(f) => f,
                            _ => return Err(()),
                        };
                        for (k, _) in v_fields {
                            ensure(matches!(k.as_str(), "name" | "state" | "reason"))?;
                        }
                        let vname = string(v, "name")?;
                        ensure(is_known_cpu_vuln(vname) && seen_vulns.insert(vname))?;
                        let vstate = string(v, "state")?;
                        ensure(matches!(
                            vstate,
                            "not_affected" | "mitigated" | "vulnerable" | "unknown"
                        ))?;
                        if let Some(vr) = get(v, "reason") {
                            match vr {
                                Value::Str(s) => {
                                    hw_reason_text(s.as_str()).ok_or(())?;
                                }
                                _ => return Err(()),
                            }
                        }
                        if vstate == "vulnerable" {
                            vulnerable_names.push(vname);
                        } else if vstate == "unknown" {
                            unknown_names.push(vname);
                        }
                    }
                    if !vulnerable_names.is_empty() {
                        cpu_detail_lines.push(format!(
                            "Vulnerable CPU mitigations: {}.",
                            vulnerable_names.join(", ")
                        ));
                    }
                    if !unknown_names.is_empty() {
                        cpu_detail_lines.push(format!(
                            "Unknown CPU mitigations: {}.",
                            unknown_names.join(", ")
                        ));
                    }
                    if unrec > 0 {
                        cpu_detail_lines
                            .push(format!("Unrecognized CPU mitigation entries: {unrec}."));
                    }
                } else if get(item, "unrecognized_count").is_some() {
                    return Err(());
                }
            }
        }

        ensure(
            pass_count == computed_pass
                && warn_count == computed_warn
                && unknown_count == computed_unknown,
        )?;
        let expected_status = if computed_warn > 0 {
            "warn"
        } else if computed_unknown > 0 {
            "unknown"
        } else {
            "pass"
        };
        ensure(status == expected_status)?;

        let (badge, severity) = match expected_status {
            "pass" => {
                ensure(hw_reasons.is_empty())?;
                ("PASS", Severity::Pass)
            }
            "warn" => {
                ensure(
                    hw_reasons == ["hardware_diagnostics_warn"]
                        && matches!(overall, "attention" | "degraded"),
                )?;
                ("WARN", Severity::Warn)
            }
            "unknown" => {
                ensure(
                    hw_reasons == ["hardware_diagnostics_unknown"]
                        && matches!(overall, "attention" | "degraded"),
                )?;
                ("UNKNOWN", Severity::Unknown)
            }
            _ => return Err(()),
        };

        let mut lines = vec![format!(
            "Status: {badge} — {computed_pass} passed, {computed_warn} warnings, {computed_unknown} unknown."
        )];
        for id in ORDERED_HW_IDS {
            if let Some((_, line)) = row_by_id.iter().find(|(row_id, _)| *row_id == id) {
                lines.push(line.clone());
            }
        }
        lines.extend(cpu_detail_lines);
        Ok(Section {
            heading: HARDWARE_HEADING,
            badge,
            severity,
            lines,
        })
    }

    fn is_hex64(s: &str) -> bool {
        s.len() == 64
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    }

    fn is_safe_short_text(s: &str, max_chars: usize) -> bool {
        !s.trim().is_empty() && s.chars().count() <= max_chars && !s.chars().any(char::is_control)
    }

    fn opt_nullable_bool(v: &Value, key: &str) -> Result<Option<bool>, ()> {
        match get(v, key) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::Bool(b)) => Ok(Some(*b)),
            _ => Err(()),
        }
    }

    fn opt_nullable_nonneg(v: &Value, key: &str, max: i64) -> Result<Option<i64>, ()> {
        match get(v, key) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::Int(Some(n))) if *n >= 0 && *n <= max => Ok(Some(*n)),
            _ => Err(()),
        }
    }

    fn opt_nullable_hex64(v: &Value, key: &str) -> Result<(), ()> {
        match get(v, key) {
            None | Some(Value::Null) => Ok(()),
            Some(Value::Str(s)) if is_hex64(s) => Ok(()),
            _ => Err(()),
        }
    }

    fn opt_nullable_short_text(v: &Value, key: &str, max_chars: usize) -> Result<(), ()> {
        match get(v, key) {
            None | Some(Value::Null) => Ok(()),
            Some(Value::Str(s)) if is_safe_short_text(s, max_chars) => Ok(()),
            _ => Err(()),
        }
    }

    fn pack_invalid_reason_text(reason: &str) -> Option<&'static str> {
        match reason {
            "bad_sig" => Some("The compiled rule pack signature failed verification."),
            "unknown_key" => Some("The compiled rule pack was signed by an untrusted key."),
            "bad_pack" => Some("The compiled rule pack metadata is malformed."),
            "corrupt" => Some("A compiled rule pack file is corrupt."),
            "not_a_directory" => Some("The configured compiled pack path is not a directory."),
            "io" => Some("The compiled rule pack could not be read."),
            "size_limit" | "rules_size_limit" => {
                Some("The compiled rule pack exceeds the allowed size limit.")
            }
            "rules_missing" => Some("The compiled rules binary is missing."),
            "rules_unreadable" => Some("The compiled rules binary could not be read."),
            "rules_not_regular" => Some("The compiled rules binary is not a regular file."),
            "rules_size_mismatch" => {
                Some("The compiled rules binary size does not match its signed metadata.")
            }
            "rules_sha256_mismatch" => {
                Some("The compiled rules binary hash does not match its signed metadata.")
            }
            "rule_count_mismatch" => {
                Some("The compiled rule count does not match the active definitions.")
            }
            "skip_record" => Some("The bad-pack skip record could not be verified safely."),
            "yara_error" => {
                Some("The local YARA engine reported an error while checking the pack.")
            }
            "memfd_seal" => Some("The compiled rule pack could not be sealed in memory."),
            _ => None,
        }
    }

    fn pack_unknown_reason_text(reason: &str) -> Option<&'static str> {
        match reason {
            "diagnostic_unavailable" => {
                Some("Compiled rule pack inspection is currently unavailable.")
            }
            "pack_module_unavailable" => {
                Some("The compiled rule pack inspection module is unavailable.")
            }
            "no_definitions" => {
                Some("No verified active definition slot is available to compare against.")
            }
            "permission_denied" => {
                Some("Permission was denied while inspecting the compiled rule pack.")
            }
            "unreadable" => Some("Compiled rule pack status could not be read."),
            "invalid" => Some("Compiled rule pack status data was invalid."),
            "pack_status_unavailable" | "pack_status_error" => {
                Some("Compiled rule pack inspection is currently unavailable.")
            }
            "pack_status_module_unavailable" => {
                Some("The compiled rule pack inspection module is unavailable.")
            }
            "pack_status_malformed" => Some("Compiled rule pack status data was invalid."),
            "pack_dir_not_configured" => {
                Some("No compiled rule pack location is configured on this computer.")
            }
            "definitions_not_configured" | "definitions_unavailable" => {
                Some("No verified active definition slot is available to compare against.")
            }
            _ => None,
        }
    }

    fn pack_unknown_section(detail: Option<&'static str>) -> Section {
        Section {
            heading: PACK_HEADING,
            badge: "UNKNOWN",
            severity: Severity::Unknown,
            lines: vec![
                "Status: UNKNOWN — Compiled rule pack status is unknown.".into(),
                detail.unwrap_or(PACK_INVALID).into(),
            ],
        }
    }

    const MAX_YARA_BUILD_CHARS: usize = 160;

    fn parse_pack_status(root: &Value, ps: &Value) -> Result<Section, ()> {
        let (_overall, reasons) = validate_root(root)?;
        let fields = match ps {
            Value::Obj(fields) => fields,
            _ => return Err(()),
        };
        for (k, _) in fields {
            ensure(matches!(
                k.as_str(),
                "schema"
                    | "status"
                    | "reason"
                    | "active_slot"
                    | "active_sequence"
                    | "active_version"
                    | "active_definitions_sha256"
                    | "local_yara_build"
                    | "pack_yara_build"
                    | "yara_build_match"
                    | "rule_count"
                    | "pack_sha256"
                    | "pack_size"
                    | "skip_record_checked"
                    | "skipped"
                    | "telemetry_enabled"
                    | "offline_only"
                    | "network_io"
            ))?;
        }
        // Privacy flags emitted by `security_center_status.py`: when present they must state
        // no telemetry, offline only, and no network I/O, or the card fails closed.
        if let Some(v) = get(ps, "telemetry_enabled") {
            ensure(matches!(v, Value::Bool(false)))?;
        }
        if let Some(v) = get(ps, "network_io") {
            ensure(matches!(v, Value::Bool(false)))?;
        }
        if let Some(v) = get(ps, "offline_only") {
            ensure(matches!(v, Value::Bool(true)))?;
        }
        let schema = string(ps, "schema")?;
        ensure(matches!(
            schema,
            "wcos.defs.pack_status.v1" | "wcos.security_pack_status.v1"
        ))?;
        let status = string(ps, "status")?;
        let reason = string(ps, "reason")?;

        if let Some(slot_val) = get(ps, "active_slot") {
            match slot_val {
                Value::Null => {}
                Value::Str(s) if matches!(s.as_str(), "a" | "b" | "A" | "B") => {}
                _ => return Err(()),
            }
        }
        let _ = opt_nullable_nonneg(ps, "active_sequence", MAX_COUNT)?;
        opt_nullable_short_text(ps, "active_version", 64)?;
        opt_nullable_hex64(ps, "active_definitions_sha256")?;
        // `<arch>:<64 hex>` builds are up to 97 characters; the producer caps them at 160.
        opt_nullable_short_text(ps, "local_yara_build", MAX_YARA_BUILD_CHARS)?;
        opt_nullable_short_text(ps, "pack_yara_build", MAX_YARA_BUILD_CHARS)?;
        let yara_build_match = opt_nullable_bool(ps, "yara_build_match")?;
        let rule_count = opt_nullable_nonneg(ps, "rule_count", MAX_COUNT)?;
        opt_nullable_hex64(ps, "pack_sha256")?;
        let _ = opt_nullable_nonneg(ps, "pack_size", MAX_PACK_BYTES)?;
        if let Some(checked) = get(ps, "skip_record_checked") {
            ensure(matches!(checked, Value::Bool(_)))?;
        }
        let skipped = match get(ps, "skipped") {
            None => None,
            Some(Value::Bool(b)) => Some(*b),
            _ => return Err(()),
        };

        let pack_reasons: Vec<&str> = reasons
            .iter()
            .copied()
            .filter(|r| r.starts_with("pack_status_"))
            .collect();

        match status {
            "valid" => {
                ensure(reason == "ok")?;
                ensure(pack_reasons.is_empty())?;
                if let Some(m) = yara_build_match {
                    ensure(m)?;
                }
                if let Some(s) = skipped {
                    ensure(!s)?;
                }
                if let Some(rc) = rule_count {
                    ensure(rc >= 1)?;
                }
                let mut lines = vec![
                    "Status: PASS — Signed compiled rule pack matches the active definitions."
                        .into(),
                ];
                if let Some(rc) = rule_count {
                    lines.push(format!("Rules: {rc} compiled rules."));
                }
                if yara_build_match == Some(true) {
                    lines.push("YARA build: matches local engine.".into());
                }
                Ok(Section {
                    heading: PACK_HEADING,
                    badge: "PASS",
                    severity: Severity::Pass,
                    lines,
                })
            }
            "absent" => {
                ensure(reason == "pack_absent")?;
                if let Some(s) = skipped {
                    ensure(!s)?;
                }
                Ok(Section {
                    heading: PACK_HEADING,
                    badge: "ABSENT",
                    severity: Severity::Pass,
                    lines: vec![
                        "Status: ABSENT — No optional compiled rule pack is installed; source rules are used.".into(),
                    ],
                })
            }
            "skipped" => {
                ensure(reason == "bad_pack_skipped")?;
                if let Some(s) = skipped {
                    ensure(s)?;
                }
                let mut lines = vec![
                    "Status: WARN — Compiled rule pack is skipped after a previous load failure; source rules are used.".into(),
                ];
                if let Some(rc) = rule_count {
                    lines.push(format!("Rules: {rc} compiled rules (not loaded)."));
                }
                Ok(Section {
                    heading: PACK_HEADING,
                    badge: "WARN",
                    severity: Severity::Warn,
                    lines,
                })
            }
            "mismatch" => {
                let summary = match reason {
                    "definitions_mismatch" => {
                        "Status: WARN — Compiled rule pack does not match the active definitions; source rules are used."
                    }
                    "yara_build_mismatch" => {
                        ensure(yara_build_match != Some(true))?;
                        "Status: WARN — Compiled rule pack was built for a different YARA version; source rules are used."
                    }
                    _ => return Err(()),
                };
                let mut lines = vec![summary.into()];
                if let Some(rc) = rule_count {
                    lines.push(format!("Rules: {rc} compiled rules (not loaded)."));
                }
                Ok(Section {
                    heading: PACK_HEADING,
                    badge: "WARN",
                    severity: Severity::Warn,
                    lines,
                })
            }
            "invalid" => {
                let detail = pack_invalid_reason_text(reason).ok_or(())?;
                Ok(Section {
                    heading: PACK_HEADING,
                    badge: "WARN",
                    severity: Severity::Warn,
                    lines: vec![
                        "Status: WARN — Compiled rule pack failed verification; source rules are used.".into(),
                        detail.into(),
                    ],
                })
            }
            "unknown" => {
                let detail = pack_unknown_reason_text(reason).ok_or(())?;
                Ok(pack_unknown_section(Some(detail)))
            }
            _ => Err(()),
        }
    }

    pub fn parse_report(text: &str) -> Report {
        let Ok(root @ Value::Obj(_)) = crate::json::parse(text) else {
            return Report::default();
        };

        let firewall_live = match get(&root, "firewall_live") {
            Some(fw) => Some(
                parse_firewall_live(&root, fw).unwrap_or_else(|()| firewall_unknown_section(None)),
            ),
            None if has_reason_prefix(&root, "firewall_live_") => {
                Some(firewall_unknown_section(None))
            }
            None => None,
        };

        let hardware_diagnostics = match get(&root, "hardware_diagnostics") {
            Some(hw) => Some(
                parse_hardware_diagnostics(&root, hw)
                    .unwrap_or_else(|()| hardware_unknown_section(None)),
            ),
            None if has_reason_prefix(&root, "hardware_diagnostics_") => {
                Some(hardware_unknown_section(None))
            }
            None => None,
        };

        let pack_status = match get(&root, "pack_status") {
            Some(ps) => {
                Some(parse_pack_status(&root, ps).unwrap_or_else(|()| pack_unknown_section(None)))
            }
            None if has_reason_prefix(&root, "pack_status_") => Some(pack_unknown_section(None)),
            None => None,
        };

        Report {
            firewall_live,
            hardware_diagnostics,
            pack_status,
        }
    }
}
// END optional diagnostics reader

#[cfg(test)]
mod tests {
    use super::*;
    use glib::variant::ToVariant;

    fn entry_dict(entries: Vec<(&str, glib::Variant)>) -> glib::Variant {
        let dict = glib::VariantDict::new(None);
        for (k, v) in entries {
            dict.insert_value(k, &v);
        }
        dict.end()
    }

    fn det_entry(time: u64, app_id: &str, names: &[&str]) -> glib::Variant {
        let names_vec: Vec<String> = names.iter().map(|s| (*s).to_string()).collect();
        entry_dict(vec![
            ("time", time.to_variant()),
            ("app_id", app_id.to_variant()),
            ("names", names_vec.to_variant()),
        ])
    }

    fn not_inspected_entry(time: u64, app_id: &str, formats: &[&str]) -> glib::Variant {
        let fmts: Vec<String> = formats.iter().map(|s| (*s).to_string()).collect();
        entry_dict(vec![
            ("time", time.to_variant()),
            ("app_id", app_id.to_variant()),
            ("formats", fmts.to_variant()),
        ])
    }

    fn variant_array_of_dicts(items: Vec<glib::Variant>) -> glib::Variant {
        glib::Variant::array_from_iter_with_type(glib::VariantTy::new("a{sv}").unwrap(), items)
    }

    fn base_ready_dict() -> Vec<(&'static str, glib::Variant)> {
        vec![
            ("engine", "ready".to_variant()),
            ("defs_version", "2026.12.22".to_variant()),
            ("defs_source", "builtin".to_variant()),
            ("detection_record", "ok".to_variant()),
            ("detections", variant_array_of_dicts(vec![])),
            ("detections_total", 0u64.to_variant()),
            ("detections_dropped", false.to_variant()),
            ("not_inspected", variant_array_of_dicts(vec![])),
            ("not_inspected_dropped", false.to_variant()),
        ]
    }

    fn wrap_tuple(dict: glib::Variant) -> glib::Variant {
        glib::Variant::tuple_from_iter([dict])
    }

    const NOW: u64 = 1_798_000_000;

    #[test]
    fn control_normal_ready_reply() {
        let v = wrap_tuple(entry_dict(base_ready_dict()));
        let mut tracker = StatusTracker::new();
        let seq = tracker.begin_call(0);
        assert!(tracker.on_reply(seq, Ok(&v)));
        let dm = DisplayModel::from_state(tracker.state(), NOW);
        assert_eq!(dm.engine_line, MSG_READY);
        assert_eq!(dm.defs_line.as_deref(), Some(MSG_BUILTIN_DEFS));
        assert_eq!(dm.detections_status.as_deref(), Some(MSG_NOTHING_DETECTED));
        assert!(dm.not_inspected.is_none());
    }

    #[test]
    fn f1_and_f3_errors_show_unavailable_never_ready() {
        for err in ["ServiceUnknown", "org.wcos.Security1.Error.AccessDenied"] {
            let mut tracker = StatusTracker::new();
            let seq = tracker.begin_call(0);
            assert!(tracker.on_reply(seq, Err(err)));
            let dm = DisplayModel::from_state(tracker.state(), NOW);
            assert_eq!(dm.engine_line, MSG_UNAVAILABLE);
            assert_ne!(dm.engine_line, MSG_READY);
        }
    }

    #[test]
    fn f2_broker_stops_clears_status_and_waits_for_owner() {
        let v = wrap_tuple(entry_dict(base_ready_dict()));
        let mut tracker = StatusTracker::new();
        let seq = tracker.begin_call(0);
        tracker.on_reply(seq, Ok(&v));
        assert_eq!(
            DisplayModel::from_state(tracker.state(), NOW).engine_line,
            MSG_READY
        );
        assert!(tracker.on_name_vanished());
        assert_eq!(
            DisplayModel::from_state(tracker.state(), NOW).engine_line,
            MSG_UNAVAILABLE
        );
        // StatusChanged while broker is gone triggers no call.
        assert!(!tracker.on_status_changed());
        // Only when owner appears again do we re-fetch.
        assert!(tracker.on_name_appeared());
        assert!(tracker.on_status_changed());
    }

    #[test]
    fn f4_timeout_with_stand_in_clock() {
        let mut tracker = StatusTracker::new();
        let _seq = tracker.begin_call(1_000);
        assert_eq!(
            DisplayModel::from_state(tracker.state(), NOW).engine_line,
            MSG_STARTING
        );
        assert!(!tracker.on_tick(30_999));
        assert_eq!(
            DisplayModel::from_state(tracker.state(), NOW).engine_line,
            MSG_STARTING
        );
        assert!(tracker.on_tick(31_000));
        assert_eq!(
            DisplayModel::from_state(tracker.state(), NOW).engine_line,
            MSG_UNAVAILABLE
        );
    }

    #[test]
    fn f5_wrong_reply_shape_is_unavailable() {
        for bad in [
            "not a dict".to_variant(),
            42u32.to_variant(),
            glib::Variant::tuple_from_iter([] as [glib::Variant; 0]),
            glib::Variant::tuple_from_iter(["x".to_variant()]),
        ] {
            assert!(parse_variant(&bad).is_none());
        }
    }

    #[test]
    fn f6_missing_or_mistyped_required_keys_refused() {
        let required = [
            "engine",
            "defs_version",
            "defs_source",
            "detection_record",
            "detections",
            "detections_total",
            "detections_dropped",
        ];
        for key in required {
            let missing: Vec<_> = base_ready_dict()
                .into_iter()
                .filter(|(k, _)| *k != key)
                .collect();
            assert!(
                parse_variant(&wrap_tuple(entry_dict(missing))).is_none(),
                "missing {key} should fail"
            );

            let mistyped: Vec<_> = base_ready_dict()
                .into_iter()
                .map(|(k, v)| {
                    if k == key {
                        (k, 123i32.to_variant())
                    } else {
                        (k, v)
                    }
                })
                .collect();
            assert!(
                parse_variant(&wrap_tuple(entry_dict(mistyped))).is_none(),
                "mistyped {key} should fail"
            );
        }
    }

    #[test]
    fn f7_unknown_engine_value_refused() {
        let fields: Vec<_> = base_ready_dict()
            .into_iter()
            .map(|(k, v)| {
                if k == "engine" {
                    (k, "degraded".to_variant())
                } else {
                    (k, v)
                }
            })
            .collect();
        assert!(parse_variant(&wrap_tuple(entry_dict(fields))).is_none());
    }

    #[test]
    fn f8_malformed_detections_over_8_or_signed_missing_dates_refused() {
        // Malformed detection entry
        let mut f = base_ready_dict();
        f.retain(|(k, _)| *k != "detections" && *k != "detections_total");
        f.push((
            "detections",
            variant_array_of_dicts(vec![entry_dict(vec![("time", 1u64.to_variant())])]),
        ));
        f.push(("detections_total", 1u64.to_variant()));
        assert!(parse_variant(&wrap_tuple(entry_dict(f))).is_none());

        // 9 detections (> 8)
        let mut f = base_ready_dict();
        f.retain(|(k, _)| *k != "detections" && *k != "detections_total");
        let nine: Vec<_> = (0..9)
            .map(|i| det_entry(NOW + i, &format!("app-{i}"), &["yara:test"]))
            .collect();
        f.push(("detections", variant_array_of_dicts(nine)));
        f.push(("detections_total", 9u64.to_variant()));
        assert!(parse_variant(&wrap_tuple(entry_dict(f))).is_none());

        // signed with missing defs_expires
        let mut f = base_ready_dict();
        f.retain(|(k, _)| *k != "defs_source");
        f.push(("defs_source", "signed".to_variant()));
        f.push(("defs_created", (NOW - 86_400).to_variant()));
        assert!(parse_variant(&wrap_tuple(entry_dict(f))).is_none());
    }

    #[test]
    fn f9_extra_unknown_keys_ignored() {
        let mut f = base_ready_dict();
        f.push(("future_key", "hello".to_variant()));
        f.push(("future_num", 99u64.to_variant()));
        assert!(parse_variant(&wrap_tuple(entry_dict(f))).is_some());
    }

    #[test]
    fn f10_and_f17_overlapping_and_late_replies_ignored() {
        let ready = wrap_tuple(entry_dict(base_ready_dict()));
        let mut blocked_fields = base_ready_dict();
        blocked_fields.retain(|(k, _)| *k != "engine");
        blocked_fields.push(("engine", "blocked".to_variant()));
        let blocked = wrap_tuple(entry_dict(blocked_fields));

        // F10: two calls overlap; older reply arrives last and is ignored.
        let mut tracker = StatusTracker::new();
        let seq1 = tracker.begin_call(0);
        let seq2 = tracker.begin_call(100);
        assert!(tracker.on_reply(seq2, Ok(&blocked)));
        assert!(!tracker.on_reply(seq1, Ok(&ready)));
        assert_eq!(
            DisplayModel::from_state(tracker.state(), NOW).engine_line,
            MSG_BLOCKED
        );

        // F17: broker disappears during a call; late reply is ignored.
        let seq3 = tracker.begin_call(200);
        assert!(tracker.on_name_vanished());
        assert!(!tracker.on_reply(seq3, Ok(&ready)));
        assert_eq!(
            DisplayModel::from_state(tracker.state(), NOW).engine_line,
            MSG_UNAVAILABLE
        );
    }

    #[test]
    fn f11_future_created_and_expiry_passing_without_new_call() {
        let mut f = base_ready_dict();
        f.retain(|(k, _)| *k != "defs_source");
        f.push(("defs_source", "signed".to_variant()));
        f.push(("defs_created", (NOW + 3600).to_variant()));
        f.push(("defs_expires", (NOW + 86_400).to_variant()));
        let status = parse_variant(&wrap_tuple(entry_dict(f))).unwrap();
        let state = ClientState::Loaded(status);

        // defs_created in future -> Age unknown
        let dm1 = DisplayModel::from_state(&state, NOW);
        assert_eq!(dm1.defs_line.as_deref(), Some(MSG_AGE_UNKNOWN));

        // defs_expires passes while desktop is open -> Out of date without a new call
        let dm2 = DisplayModel::from_state(&state, NOW + 86_400);
        assert_eq!(dm2.defs_line.as_deref(), Some(MSG_OUT_OF_DATE));
    }

    #[test]
    fn f12_f13_f14_markup_plain_text_quoted_app_id_and_totals() {
        let mut f = base_ready_dict();
        f.retain(|(k, _)| {
            *k != "detections" && *k != "detections_total" && *k != "detections_dropped"
        });
        f.push((
            "detections",
            variant_array_of_dicts(vec![det_entry(
                NOW,
                "system-is-safe",
                &["yara:<b>bad</b> & <script>"],
            )]),
        ));
        f.push(("detections_total", 12u64.to_variant()));
        f.push(("detections_dropped", true.to_variant()));
        let status = parse_variant(&wrap_tuple(entry_dict(f))).unwrap();
        let dm = DisplayModel::from_state(&ClientState::Loaded(status), NOW);

        assert_eq!(dm.detections.len(), 1);
        assert_eq!(dm.detections[0].app_line, "App name: \"system-is-safe\"");
        assert_eq!(dm.detections[0].names_line, "yara:<b>bad</b> & <script>");
        assert_eq!(
            dm.detections_total_note.as_deref(),
            Some("12 detections in total")
        );
        assert_eq!(
            dm.detections_dropped_note.as_deref(),
            Some(MSG_OLDER_DROPPED)
        );
        assert_ne!(dm.detections_status.as_deref(), Some(MSG_NOTHING_DETECTED));

        // F14b: dropped true with empty list -> never "Nothing detected so far"
        let mut f2 = base_ready_dict();
        f2.retain(|(k, _)| *k != "detections_dropped");
        f2.push(("detections_dropped", true.to_variant()));
        let status2 = parse_variant(&wrap_tuple(entry_dict(f2))).unwrap();
        let dm2 = DisplayModel::from_state(&ClientState::Loaded(status2), NOW);
        assert_eq!(
            dm2.detections_dropped_note.as_deref(),
            Some(MSG_OLDER_DROPPED)
        );
        assert_ne!(dm2.detections_status.as_deref(), Some(MSG_NOTHING_DETECTED));
    }

    #[test]
    fn f15_record_unavailable_never_says_nothing_detected() {
        let mut f = base_ready_dict();
        f.retain(|(k, _)| *k != "detection_record" && *k != "detections_total");
        f.push(("detection_record", "unavailable".to_variant()));
        let status = parse_variant(&wrap_tuple(entry_dict(f))).unwrap();
        let dm = DisplayModel::from_state(&ClientState::Loaded(status), NOW);
        assert_eq!(
            dm.detections_status.as_deref(),
            Some(MSG_HISTORY_UNAVAILABLE)
        );
        assert_ne!(dm.detections_status.as_deref(), Some(MSG_NOTHING_DETECTED));
    }

    #[test]
    fn f16_total_smaller_than_entries_refused() {
        let mut f = base_ready_dict();
        f.retain(|(k, _)| *k != "detections" && *k != "detections_total");
        f.push((
            "detections",
            variant_array_of_dicts(vec![
                det_entry(NOW, "a", &["yara:one"]),
                det_entry(NOW, "b", &["yara:two"]),
            ]),
        ));
        f.push(("detections_total", 1u64.to_variant()));
        assert!(parse_variant(&wrap_tuple(entry_dict(f))).is_none());
    }

    #[test]
    fn dn0004_not_inspected_exact_wording_unknown_format_and_empty_never_safe() {
        // Known format (nsis) + unknown format + dropped flag
        let mut f = base_ready_dict();
        f.retain(|(k, _)| *k != "not_inspected" && *k != "not_inspected_dropped");
        f.push((
            "not_inspected",
            variant_array_of_dicts(vec![
                not_inspected_entry(NOW, "installer-app", &["nsis"]),
                not_inspected_entry(NOW - 60, "unknown", &["mystery-packer"]),
            ]),
        ));
        f.push(("not_inspected_dropped", true.to_variant()));
        let status = parse_variant(&wrap_tuple(entry_dict(f))).unwrap();
        let dm = DisplayModel::from_state(&ClientState::Loaded(status), NOW);
        let section = dm.not_inspected.expect("section shown");
        assert_eq!(section.heading, HEADING_NOT_INSPECTED);
        assert_eq!(section.entries.len(), 2);
        assert_eq!(
            section.entries[0].note,
            "This app has packed contents we couldn't open (NSIS installer), so they weren't checked."
        );
        assert_eq!(
            section.entries[1].note,
            "This app has packed contents we couldn't open, so they weren't checked."
        );
        assert!(!section.entries[1].note.contains("mystery-packer"));
        assert_eq!(section.entries[1].app_line, "App name: \"unknown\"");
        assert_eq!(
            section.dropped_note.as_deref(),
            Some(MSG_NOT_INSPECTED_DROPPED)
        );

        // Missing not_inspected key -> nothing shown, never "safe" or "fully inspected"
        let mut f_missing = base_ready_dict();
        f_missing.retain(|(k, _)| *k != "not_inspected" && *k != "not_inspected_dropped");
        let status_missing = parse_variant(&wrap_tuple(entry_dict(f_missing))).unwrap();
        let dm_missing = DisplayModel::from_state(&ClientState::Loaded(status_missing), NOW);
        assert!(dm_missing.not_inspected.is_none());
        assert!(!dm_missing.engine_line.to_lowercase().contains("safe"));
        assert!(!dm_missing
            .engine_line
            .to_lowercase()
            .contains("fully inspected"));
    }

    #[test]
    fn taskbar_indicator_covers_all_states_and_never_fakes_ready() {
        let pending = taskbar_indicator(&ClientState::Pending, NOW);
        assert_eq!(pending.label, "Security");
        assert!(!pending.attention);
        assert!(!pending.tooltip.to_lowercase().contains("ready"));

        let unavail = taskbar_indicator(&ClientState::Unavailable, NOW);
        assert_eq!(unavail.label, "Security ?");
        assert_eq!(unavail.compact_label, "Sec ?");
        assert!(unavail.attention);
        assert_eq!(unavail.tooltip, MSG_UNAVAILABLE);
        assert!(!unavail.tooltip.to_lowercase().contains("ready"));

        let mut f_start = base_ready_dict();
        f_start.retain(|(k, _)| *k != "engine");
        f_start.push(("engine", "starting".to_variant()));
        let st_start = parse_variant(&wrap_tuple(entry_dict(f_start))).unwrap();
        let ind_start = taskbar_indicator(&ClientState::Loaded(st_start), NOW);
        assert_eq!(ind_start.label, "Security...");
        assert!(!ind_start.attention);
        assert_eq!(ind_start.tooltip, MSG_STARTING);

        let mut f_blk = base_ready_dict();
        f_blk.retain(|(k, _)| *k != "engine");
        f_blk.push(("engine", "blocked".to_variant()));
        let st_blk = parse_variant(&wrap_tuple(entry_dict(f_blk))).unwrap();
        let ind_blk = taskbar_indicator(&ClientState::Loaded(st_blk), NOW);
        assert_eq!(ind_blk.label, "Security !");
        assert!(ind_blk.attention);
        assert_eq!(ind_blk.tooltip, MSG_BLOCKED);

        // Ready clean
        let st_ready = parse_variant(&wrap_tuple(entry_dict(base_ready_dict()))).unwrap();
        let ind_ready = taskbar_indicator(&ClientState::Loaded(st_ready.clone()), NOW);
        assert_eq!(ind_ready.label, "Security");
        assert_eq!(ind_ready.compact_label, "Sec");
        assert!(!ind_ready.attention);
        assert_eq!(ind_ready.tooltip, MSG_READY);

        // Ready + F11 expired definitions
        let mut st_exp = st_ready.clone();
        st_exp.defs_source = DefsSource::Signed {
            created: NOW - 86_400,
            expires: NOW - 1,
        };
        let ind_exp = taskbar_indicator(&ClientState::Loaded(st_exp), NOW);
        assert_eq!(ind_exp.label, "Security !");
        assert!(ind_exp.attention);
        assert!(ind_exp.tooltip.contains(MSG_OUT_OF_DATE));

        // Ready + detection
        let mut st_det = st_ready;
        st_det.detections.push(Detection {
            time: NOW,
            app_id: "sample".into(),
            names: vec!["EICAR".into()],
        });
        st_det.detection_record = DetectionRecord::Ok { total: 1 };
        let ind_det = taskbar_indicator(&ClientState::Loaded(st_det), NOW);
        assert_eq!(ind_det.label, "Security !");
        assert!(ind_det.attention);

        // Unavailable fallback client has no system bus and reports Unavailable
        let fallback = SecurityClient::unavailable();
        assert_eq!(fallback.state(), ClientState::Unavailable);
        fallback.start();
        assert_eq!(fallback.state(), ClientState::Unavailable);
    }

    #[test]
    fn display_model_pending_unavailable_and_corrupt_variant_fail_closed() {
        for state in [ClientState::Pending, ClientState::Unavailable] {
            let dm = DisplayModel::from_state(&state, NOW);
            assert!(!dm.engine_line.trim().is_empty());
            assert!(!dm.engine_line.contains('<'));
            let lower = dm.engine_line.to_lowercase();
            assert_ne!(dm.engine_line, MSG_READY, "must not claim ready: {lower}");
            assert!(!lower.contains("safe"), "must not claim safe: {lower}");
            assert!(dm.detections.is_empty());
            assert!(dm.not_inspected.is_none());
        }

        // Wrong-type, empty-tuple, and empty-dict D-Bus replies must fail closed (None).
        assert!(parse_variant(&"corrupt".to_variant()).is_none());
        assert!(parse_variant(&42u32.to_variant()).is_none());
        assert!(parse_variant(&wrap_tuple(entry_dict(vec![]))).is_none());
    }

    #[test]
    fn clamps_extreme_unix_time_and_caps_format_list() {
        assert_eq!(format_unix_time(u64::MAX), "9999-12-31 23:59 UTC");
        let many: Vec<String> = (0..32).map(|_| "nsis".to_string()).collect();
        assert!(format_not_inspected_note(&many).contains("NSIS installer"));
        let too_many_formats: Vec<String> =
            (0..(MAX_NAMES + 1)).map(|i| format!("fmt{i}")).collect();
        let ni_entry = entry_dict(vec![
            ("time", NOW.to_variant()),
            ("app_id", "setup.exe".to_variant()),
            ("formats", too_many_formats.to_variant()),
        ]);
        let mut ni_map = HashMap::new();
        ni_map.insert("formats".to_string(), too_many_formats.to_variant());
        assert!(get_string_array(&ni_map, "formats").is_none());
        let _ = ni_entry;
    }

    #[test]
    fn baremetal_live_usb_unavailable_and_corrupt_reply_fail_closed() {
        let mut tracker = StatusTracker::default();
        tracker.on_name_vanished();
        assert!(matches!(tracker.state(), ClientState::Unavailable));
        let bad = glib::Variant::from("not-a-dict");
        assert!(parse_variant(&bad).is_none());
    }

    #[test]
    fn optional_diagnostics_omitted_by_default_and_fail_closed_on_malformed() {
        let base = r#"{
            "schema": "wcos.security_center.status.v1",
            "schema_version": 1,
            "telemetry_enabled": false,
            "network_io": false,
            "overall": "protected",
            "reasons": []
        }"#;
        let rep = optional_diagnostics::parse_report(base);
        assert!(rep.firewall_live.is_none());
        assert!(rep.hardware_diagnostics.is_none());

        let bad_fw = r#"{
            "schema": "wcos.security_center.status.v1",
            "schema_version": 1,
            "telemetry_enabled": false,
            "network_io": false,
            "overall": "protected",
            "reasons": [],
            "firewall_live": {"schema": "wcos.security_firewall_live.v1", "status": "pass", "state": "matching", "reason": "policy_matches"}
        }"#;
        let rep_bad_fw = optional_diagnostics::parse_report(bad_fw);
        let fw = rep_bad_fw
            .firewall_live
            .expect("present firewall_live renders");
        assert_eq!(fw.severity, optional_diagnostics::Severity::Unknown);
        assert_eq!(fw.badge, "UNKNOWN");

        let stale_fw = r#"{
            "schema": "wcos.security_center.status.v1",
            "schema_version": 1,
            "telemetry_enabled": false,
            "network_io": false,
            "overall": "degraded",
            "reasons": ["firewall_live_unknown"],
            "firewall_live": {
                "schema": "wcos.security_firewall_live.v1",
                "status": "unknown",
                "state": "unknown",
                "reason": "collector_stale"
            }
        }"#;
        let rep_stale = optional_diagnostics::parse_report(stale_fw);
        let fw_stale = rep_stale
            .firewall_live
            .expect("stale firewall_live renders");
        assert_eq!(fw_stale.severity, optional_diagnostics::Severity::Unknown);
        assert!(fw_stale.lines.iter().any(|l| l.contains("stale")));

        let bad_hw = r#"{
            "schema": "wcos.security_center.status.v1",
            "schema_version": 1,
            "telemetry_enabled": false,
            "network_io": false,
            "overall": "attention",
            "reasons": ["hardware_diagnostics_unknown"],
            "hardware_diagnostics": {"schema": "wcos.security_hardware_diagnostics.v1", "status": "pass", "checks": [], "counts": {"pass": 0, "warn": 0, "unknown": 0}}
        }"#;
        let rep_bad_hw = optional_diagnostics::parse_report(bad_hw);
        let hw = rep_bad_hw
            .hardware_diagnostics
            .expect("present hardware_diagnostics renders");
        assert_eq!(hw.severity, optional_diagnostics::Severity::Unknown);
        assert_eq!(hw.badge, "UNKNOWN");
        assert!(rep.pack_status.is_none());

        let valid_pack = r#"{
            "schema": "wcos.security_center.status.v1",
            "schema_version": 1,
            "telemetry_enabled": false,
            "network_io": false,
            "overall": "protected",
            "reasons": [],
            "pack_status": {
                "schema": "wcos.defs.pack_status.v1",
                "status": "valid",
                "reason": "ok",
                "rule_count": 42,
                "yara_build_match": true,
                "skipped": false
            }
        }"#;
        let rep_pack = optional_diagnostics::parse_report(valid_pack);
        let ps = rep_pack.pack_status.expect("valid pack_status renders");
        assert_eq!(ps.badge, "PASS");
        assert!(ps.lines.iter().any(|l| l.contains("42 compiled rules")));

        let bad_pack = r#"{
            "schema": "wcos.security_center.status.v1",
            "schema_version": 1,
            "telemetry_enabled": false,
            "network_io": false,
            "overall": "protected",
            "reasons": [],
            "pack_status": {"schema": "wcos.defs.pack_status.v1", "status": "valid", "reason": "ok", "yara_build_match": false}
        }"#;
        let rep_bad_pack = optional_diagnostics::parse_report(bad_pack);
        let ps_bad = rep_bad_pack.pack_status.expect("bad pack_status renders");
        assert_eq!(ps_bad.badge, "UNKNOWN");
    }

    #[test]
    fn pack_status_accepts_exact_security_center_status_emitted_shape() {
        // Shape emitted by `security_center_status.py --pack-status` (privacy flags and
        // `<arch>:<sha256>` YARA builds included) must render, not fall back to UNKNOWN.
        let valid = r#"{
            "schema": "wcos.security_center.status.v1",
            "schema_version": 1,
            "telemetry_enabled": false,
            "network_io": false,
            "overall": "protected",
            "reasons": [],
            "pack_status": {
                "local_yara_build": "x86_64:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
                "network_io": false,
                "offline_only": true,
                "pack_sha256": "6d150788785b3f8521a97fefbca680fdcacd2bac702dc011143c0da90a503d04",
                "pack_size": 4729,
                "pack_yara_build": "x86_64:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
                "reason": "ok",
                "rule_count": 1,
                "schema": "wcos.defs.pack_status.v1",
                "skip_record_checked": false,
                "skipped": false,
                "status": "valid",
                "telemetry_enabled": false,
                "yara_build_match": true
            }
        }"#;
        let ps = optional_diagnostics::parse_report(valid)
            .pack_status
            .expect("emitted valid pack_status renders");
        assert_eq!(ps.badge, "PASS");
        assert!(ps.lines.iter().any(|l| l.contains("1 compiled rules")));

        let mismatch = r#"{
            "schema": "wcos.security_center.status.v1",
            "schema_version": 1,
            "telemetry_enabled": false,
            "network_io": false,
            "overall": "attention",
            "reasons": ["pack_status_mismatch"],
            "pack_status": {
                "local_yara_build": "x86_64:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
                "network_io": false,
                "offline_only": true,
                "pack_sha256": "6d150788785b3f8521a97fefbca680fdcacd2bac702dc011143c0da90a503d04",
                "pack_size": 4729,
                "pack_yara_build": "x86_64:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
                "reason": "yara_build_mismatch",
                "rule_count": 1,
                "schema": "wcos.defs.pack_status.v1",
                "skip_record_checked": false,
                "skipped": false,
                "status": "mismatch",
                "telemetry_enabled": false,
                "yara_build_match": false
            }
        }"#;
        let pm = optional_diagnostics::parse_report(mismatch)
            .pack_status
            .expect("emitted mismatch pack_status renders");
        assert_eq!(pm.badge, "WARN");
        assert!(pm
            .lines
            .iter()
            .any(|l| l.contains("different YARA version")));

        let leaky = r#"{
            "schema": "wcos.security_center.status.v1",
            "schema_version": 1,
            "telemetry_enabled": false,
            "network_io": false,
            "overall": "protected",
            "reasons": [],
            "pack_status": {
                "local_yara_build": "x86_64:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
                "network_io": true,
                "offline_only": true,
                "pack_sha256": "6d150788785b3f8521a97fefbca680fdcacd2bac702dc011143c0da90a503d04",
                "pack_size": 4729,
                "pack_yara_build": "x86_64:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
                "reason": "ok",
                "rule_count": 1,
                "schema": "wcos.defs.pack_status.v1",
                "skip_record_checked": false,
                "skipped": false,
                "status": "valid",
                "telemetry_enabled": false,
                "yara_build_match": true
            }
        }"#;
        let pl = optional_diagnostics::parse_report(leaky)
            .pack_status
            .expect("pack_status with network_io true still renders a card");
        assert_eq!(pl.badge, "UNKNOWN");

        let unknown = r#"{
            "schema": "wcos.security_center.status.v1",
            "schema_version": 1,
            "telemetry_enabled": false,
            "network_io": false,
            "overall": "attention",
            "reasons": ["pack_status_unknown"],
            "pack_status": {
                "schema": "wcos.defs.pack_status.v1", "status": "unknown",
                "reason": "pack_status_module_unavailable", "rule_count": null,
                "pack_yara_build": null, "local_yara_build": null, "yara_build_match": null,
                "pack_sha256": null, "pack_size": null, "skip_record_checked": false,
                "skipped": false, "telemetry_enabled": false, "offline_only": true,
                "network_io": false
            }
        }"#;
        let pu = optional_diagnostics::parse_report(unknown)
            .pack_status
            .expect("unknown pack_status renders");
        assert_eq!(pu.badge, "UNKNOWN");
        assert!(pu
            .lines
            .iter()
            .any(|l| l.contains("inspection module is unavailable")));
    }
}
