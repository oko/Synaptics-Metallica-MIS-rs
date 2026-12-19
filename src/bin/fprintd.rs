// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `synaptics-metallica-fprintd`: an fprintd-compatible D-Bus service.
//!
//! Implements `net.reactivated.Fprint.Manager` and
//! `net.reactivated.Fprint.Device` on the system bus, so GNOME (lock
//! screen, Settings), KDE, `pam_fprintd` and the `fprintd-*` tools can
//! use the sensor. It replaces stock fprintd, which has no driver for
//! this device; both cannot own the bus name at the same time.
//!
//! Unix users map to on-device SID identities the same way as
//! python-validity's `dbus-service`
//! (`S-1-5-21-111111111-1111111111-1111111111-<uid>`), so prints
//! enrolled by either stack are interchangeable. Override per user in
//! [`USER_SID_CONFIG`].
//!
//! Authorization is uid-based (no polkit yet): root may act for any
//! user, everyone else only for themselves.

use std::collections::HashMap;
use std::ffi::{CStr, CString};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use think_touch::db::{SidIdentity, User, subtype_name};
use think_touch::device::{Device, EnrollEvent, EnrollResult, IdentifyResult};
use zbus::message::Header;
use zbus::names::BusName;
use zbus::zvariant::{ObjectPath, OwnedObjectPath};
use zbus::{Connection, interface};

const BUS_NAME: &str = "net.reactivated.Fprint";
const MANAGER_PATH: &str = "/net/reactivated/Fprint/Manager";
const DEVICE_PATH: &str = "/net/reactivated/Fprint/Device/0";
const DEVICE_IFACE: &str = "net.reactivated.Fprint.Device";
/// Optional `username = S-1-5-…` lines overriding the default SID mapping.
const USER_SID_CONFIG: &str = "/etc/synaptics-metallica-mis/user-sid.conf";
/// Release the USB device after this long without a claim or action,
/// so the CLI / `pam_exec` path can use the sensor in between.
const IDLE_CLOSE: Duration = Duration::from_secs(30);
/// Accepted presses the device usually needs before it emits a template.
const NUM_ENROLL_STAGES: i32 = 6;

#[derive(Debug, zbus::DBusError)]
#[zbus(prefix = "net.reactivated.Fprint.Error")]
enum FprintError {
    #[zbus(error)]
    ZBus(zbus::Error),
    PermissionDenied(String),
    AlreadyInUse(String),
    Internal(String),
    NoEnrolledPrints(String),
    FingerAlreadyEnrolled(String),
    ClaimDevice(String),
    PrintsNotDeleted(String),
    NoActionInProgress(String),
    InvalidFingername(String),
    NoSuchDevice(String),
}

type Result<T> = std::result::Result<T, FprintError>;

fn internal(e: impl std::fmt::Display) -> FprintError {
    FprintError::Internal(e.to_string())
}

// ---- users ---------------------------------------------------------------

/// `getpwnam(3)`: username → uid.
fn uid_of(name: &str) -> Option<u32> {
    let cname = CString::new(name).ok()?;
    let mut pw: libc::passwd = unsafe { std::mem::zeroed() };
    let mut buf = vec![0 as libc::c_char; 4096];
    let mut out: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: all pointers are valid for the call; `buf` outlives `pw`'s use.
    let rc = unsafe {
        libc::getpwnam_r(
            cname.as_ptr(),
            &mut pw,
            buf.as_mut_ptr(),
            buf.len(),
            &mut out,
        )
    };
    (rc == 0 && !out.is_null()).then_some(pw.pw_uid)
}

/// `getpwuid(3)`: uid → username.
fn name_of(uid: u32) -> Option<String> {
    let mut pw: libc::passwd = unsafe { std::mem::zeroed() };
    let mut buf = vec![0 as libc::c_char; 4096];
    let mut out: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: as above; `pw_name` points into `buf`, copied before return.
    let rc = unsafe { libc::getpwuid_r(uid, &mut pw, buf.as_mut_ptr(), buf.len(), &mut out) };
    if rc != 0 || out.is_null() {
        return None;
    }
    Some(
        unsafe { CStr::from_ptr(pw.pw_name) }
            .to_string_lossy()
            .into_owned(),
    )
}

fn load_sid_overrides() -> HashMap<String, String> {
    let Ok(text) = std::fs::read_to_string(USER_SID_CONFIG) else {
        return HashMap::new();
    };
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter_map(|l| l.split_once('='))
        .map(|(u, s)| (u.trim().to_owned(), s.trim().to_owned()))
        .collect()
}

/// Username → on-device identity (python-validity compatible).
fn identity_for(username: &str) -> Result<SidIdentity> {
    let uid = uid_of(username)
        .ok_or_else(|| FprintError::PermissionDenied(format!("unknown user {username}")))?;
    let sid = load_sid_overrides()
        .remove(username)
        .unwrap_or_else(|| format!("S-1-5-21-111111111-1111111111-1111111111-{uid}"));
    sid.parse()
        .map_err(|e| internal(format!("bad SID for {username}: {e}")))
}

fn subtype_of(finger: &str) -> Option<u16> {
    (1..=10).find(|&s| subtype_name(s) == Some(finger))
}

fn finger_names(user: &User) -> Vec<String> {
    user.fingers
        .iter()
        .filter_map(|f| subtype_name(f.subtype))
        .filter(|n| subtype_of(n).is_some())
        .map(str::to_owned)
        .collect()
}

/// The caller's uid and username, from the bus daemon.
async fn caller(conn: &Connection, hdr: &Header<'_>) -> Result<(String, u32, String)> {
    let sender = hdr
        .sender()
        .ok_or_else(|| internal("message without sender"))?
        .to_owned();
    let dbus = zbus::fdo::DBusProxy::new(conn).await.map_err(internal)?;
    let uid = dbus
        .get_connection_unix_user(BusName::from(sender.clone()))
        .await
        .map_err(internal)?;
    let name = name_of(uid).ok_or_else(|| internal(format!("no passwd entry for uid {uid}")))?;
    Ok((sender.to_string(), uid, name))
}

/// Resolve the username a request is about, enforcing that non-root
/// callers only act for themselves.
fn target_user(requested: &str, caller_uid: u32, caller_name: &str) -> Result<String> {
    if requested.is_empty() || requested == caller_name {
        return Ok(caller_name.to_owned());
    }
    if caller_uid == 0 {
        return Ok(requested.to_owned());
    }
    Err(FprintError::PermissionDenied(format!(
        "{caller_name} may not act for {requested}"
    )))
}

// ---- shared state ------------------------------------------------------------

struct ClaimInfo {
    sender: String,
    username: String,
    identity: SidIdentity,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ActionKind {
    Verify,
    Enroll,
}

struct Action {
    kind: ActionKind,
    cancel: Arc<AtomicBool>,
    thread: JoinHandle<()>,
}

#[derive(Default)]
struct State {
    claim: Option<ClaimInfo>,
    action: Option<Action>,
}

struct DevSlot {
    device: Option<Device>,
    last_used: Instant,
}

struct Shared {
    state: Mutex<State>,
    dev: Mutex<DevSlot>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl Shared {
    /// Run `f` against the (lazily opened) device. On a transport-level
    /// failure the device is dropped so the next call re-opens it — this
    /// also recovers after suspend/resume.
    fn with_device<T>(
        &self,
        f: impl FnOnce(&mut Device) -> think_touch::Result<T>,
    ) -> think_touch::Result<T> {
        let mut slot = lock(&self.dev);
        if slot.device.is_none() {
            log::info!("opening sensor");
            slot.device = Some(Device::open()?);
        }
        let dev = slot.device.as_mut().expect("just opened");
        let r = f(dev);
        slot.last_used = Instant::now();
        if r.is_err() {
            log::warn!("device operation failed; closing session");
            slot.device = None;
        }
        r
    }

    fn lookup(&self, identity: &SidIdentity) -> Result<Option<User>> {
        self.with_device(|d| d.lookup_user(identity))
            .map_err(internal)
    }

    /// Close the USB session when nobody has used it for a while.
    fn idle_closer(self: Arc<Self>) {
        loop {
            std::thread::sleep(Duration::from_secs(5));
            let busy = {
                let st = lock(&self.state);
                st.claim.is_some() || st.action.is_some()
            };
            if busy {
                continue;
            }
            if let Ok(mut slot) = self.dev.try_lock()
                && slot.device.is_some()
                && slot.last_used.elapsed() > IDLE_CLOSE
            {
                log::info!("idle: closing sensor");
                slot.device = None;
            }
        }
    }
}

/// Emit `VerifyStatus` / `EnrollStatus` (`(s result, b done)`) from a worker thread.
fn emit_status(conn: &Connection, member: &str, result: &str, done: bool) {
    let r = zbus::block_on(conn.emit_signal(
        None::<BusName<'_>>,
        DEVICE_PATH,
        DEVICE_IFACE,
        member,
        &(result, done),
    ));
    if let Err(e) = r {
        log::warn!("emitting {member}: {e}");
    }
}

/// Emit `VerifyFingerSelected(s finger)`.
fn emit_selected(conn: &Connection, finger: &str) {
    let r = zbus::block_on(conn.emit_signal(
        None::<BusName<'_>>,
        DEVICE_PATH,
        DEVICE_IFACE,
        "VerifyFingerSelected",
        &(finger,),
    ));
    if let Err(e) = r {
        log::warn!("emitting VerifyFingerSelected: {e}");
    }
}

// ---- Manager -----------------------------------------------------------------

struct Manager;

#[interface(name = "net.reactivated.Fprint.Manager")]
impl Manager {
    fn get_devices(&self) -> Vec<OwnedObjectPath> {
        if sensor_present() {
            vec![device_path()]
        } else {
            Vec::new()
        }
    }

    fn get_default_device(&self) -> Result<OwnedObjectPath> {
        if sensor_present() {
            Ok(device_path())
        } else {
            Err(FprintError::NoSuchDevice(
                "no supported sensor attached".into(),
            ))
        }
    }
}

fn sensor_present() -> bool {
    think_touch::usb::enumerate()
        .map(|v| !v.is_empty())
        .unwrap_or(false)
}

fn device_path() -> OwnedObjectPath {
    ObjectPath::try_from(DEVICE_PATH)
        .expect("valid path")
        .into()
}

// ---- Device ------------------------------------------------------------------

struct FprintDevice {
    shared: Arc<Shared>,
}

impl FprintDevice {
    /// The claim held by `sender`, or a ClaimDevice error.
    fn claimed_by(&self, sender: &str) -> Result<(String, SidIdentity)> {
        let st = lock(&self.shared.state);
        match &st.claim {
            Some(c) if c.sender == sender => Ok((c.username.clone(), c.identity.clone())),
            _ => Err(FprintError::ClaimDevice(
                "device not claimed by caller".into(),
            )),
        }
    }

    fn sender(hdr: &Header<'_>) -> Result<String> {
        Ok(hdr
            .sender()
            .ok_or_else(|| internal("message without sender"))?
            .to_string())
    }

    /// Cancel the running action (if `kind` matches) and wait for its
    /// worker to finish talking to the device.
    async fn stop_action(&self, kind: ActionKind) -> Result<()> {
        let action = {
            let mut st = lock(&self.shared.state);
            match &st.action {
                Some(a) if a.kind == kind => st.action.take(),
                _ => None,
            }
        };
        let Some(action) = action else {
            return Err(FprintError::NoActionInProgress(
                "no action in progress".into(),
            ));
        };
        action.cancel.store(true, Ordering::Relaxed);
        blocking::unblock(move || {
            let _ = action.thread.join();
        })
        .await;
        Ok(())
    }

    fn start_action(
        &self,
        kind: ActionKind,
        work: impl FnOnce(Arc<Shared>, Arc<AtomicBool>) + Send + 'static,
    ) -> Result<()> {
        let mut st = lock(&self.shared.state);
        if st.action.is_some() {
            return Err(FprintError::AlreadyInUse(
                "another action is in progress".into(),
            ));
        }
        let cancel = Arc::new(AtomicBool::new(false));
        let (shared, c) = (self.shared.clone(), cancel.clone());
        let thread = std::thread::spawn(move || work(shared, c));
        st.action = Some(Action {
            kind,
            cancel,
            thread,
        });
        Ok(())
    }
}

#[interface(name = "net.reactivated.Fprint.Device")]
impl FprintDevice {
    async fn list_enrolled_fingers(
        &self,
        username: &str,
        #[zbus(header)] hdr: Header<'_>,
        #[zbus(connection)] conn: &Connection,
    ) -> Result<Vec<String>> {
        let (_, uid, name) = caller(conn, &hdr).await?;
        let user = target_user(username, uid, &name)?;
        let identity = identity_for(&user)?;
        let shared = self.shared.clone();
        let rec = blocking::unblock(move || shared.lookup(&identity)).await?;
        let fingers = rec.map(|u| finger_names(&u)).unwrap_or_default();
        if fingers.is_empty() {
            return Err(FprintError::NoEnrolledPrints(format!(
                "no prints for {user}"
            )));
        }
        Ok(fingers)
    }

    async fn claim(
        &self,
        username: &str,
        #[zbus(header)] hdr: Header<'_>,
        #[zbus(connection)] conn: &Connection,
    ) -> Result<()> {
        let (sender, uid, name) = caller(conn, &hdr).await?;
        let user = target_user(username, uid, &name)?;
        let identity = identity_for(&user)?;

        // A claimer that vanished without Release() must not wedge the device.
        let stale = lock(&self.shared.state)
            .claim
            .as_ref()
            .map(|c| c.sender.clone());
        if let Some(old) = stale {
            let dbus = zbus::fdo::DBusProxy::new(conn).await.map_err(internal)?;
            let alive = match BusName::try_from(old.as_str()) {
                Ok(n) => dbus.name_has_owner(n).await.unwrap_or(true),
                Err(_) => false,
            };
            if alive {
                return Err(FprintError::AlreadyInUse("device already claimed".into()));
            }
            log::info!("previous claimer {old} is gone; reclaiming");
            let action = lock(&self.shared.state).action.take();
            if let Some(a) = action {
                a.cancel.store(true, Ordering::Relaxed);
                let _ = blocking::unblock(move || a.thread.join()).await;
            }
            lock(&self.shared.state).claim = None;
        }

        // Open the sensor now so Claim fails if it is unusable.
        let shared = self.shared.clone();
        blocking::unblock(move || shared.with_device(|_| Ok(())))
            .await
            .map_err(internal)?;

        let mut st = lock(&self.shared.state);
        if st.claim.is_some() {
            return Err(FprintError::AlreadyInUse("device already claimed".into()));
        }
        log::info!("claimed by {sender} for {user}");
        st.claim = Some(ClaimInfo {
            sender,
            username: user,
            identity,
        });
        Ok(())
    }

    async fn release(&self, #[zbus(header)] hdr: Header<'_>) -> Result<()> {
        let sender = Self::sender(&hdr)?;
        self.claimed_by(&sender)?;
        let action = lock(&self.shared.state).action.take();
        if let Some(a) = action {
            a.cancel.store(true, Ordering::Relaxed);
            let _ = blocking::unblock(move || a.thread.join()).await;
        }
        lock(&self.shared.state).claim = None;
        log::info!("released by {sender}");
        Ok(())
    }

    async fn verify_start(
        &self,
        finger_name: &str,
        #[zbus(header)] hdr: Header<'_>,
        #[zbus(connection)] conn: &Connection,
    ) -> Result<()> {
        let (_, identity) = self.claimed_by(&Self::sender(&hdr)?)?;
        let wanted = match finger_name {
            "" | "any" => None,
            f => Some(subtype_of(f).ok_or_else(|| FprintError::InvalidFingername(f.to_owned()))?),
        };
        let shared = self.shared.clone();
        let user = blocking::unblock(move || shared.lookup(&identity))
            .await?
            .filter(|u| !u.fingers.is_empty())
            .ok_or_else(|| FprintError::NoEnrolledPrints("no enrolled prints".into()))?;
        if let Some(s) = wanted
            && !user.fingers.iter().any(|f| f.subtype == s)
        {
            return Err(FprintError::NoEnrolledPrints(format!(
                "{finger_name} not enrolled"
            )));
        }

        let conn = conn.clone();
        let selected = if wanted.is_some() {
            finger_name.to_owned()
        } else {
            "any".to_owned()
        };
        self.start_action(ActionKind::Verify, move |shared, cancel| {
            emit_selected(&conn, &selected);
            loop {
                let r = shared.with_device(|d| d.identify(Some(user.dbid), &cancel, &mut || {}));
                if let Ok(IdentifyResult::Match { user_dbid, subtype }) = r {
                    log::info!(
                        "matcher: user {user_dbid} finger {subtype} (claimed user {})",
                        user.dbid
                    );
                }
                let (status, done) = match r {
                    Ok(IdentifyResult::Match { user_dbid, subtype })
                        if user_dbid == user.dbid && wanted.is_none_or(|w| w == subtype) =>
                    {
                        ("verify-match", true)
                    }
                    Ok(IdentifyResult::Match { .. } | IdentifyResult::NoMatch) => {
                        ("verify-no-match", true)
                    }
                    Ok(IdentifyResult::RetryScan) => ("verify-retry-scan", false),
                    Ok(IdentifyResult::Cancelled) => return,
                    Err(e) => {
                        log::error!("verify: {e}");
                        ("verify-unknown-error", true)
                    }
                };
                log::info!("verify: {status}");
                emit_status(&conn, "VerifyStatus", status, done);
                if done {
                    return;
                }
            }
        })
    }

    async fn verify_stop(&self, #[zbus(header)] hdr: Header<'_>) -> Result<()> {
        self.claimed_by(&Self::sender(&hdr)?)?;
        self.stop_action(ActionKind::Verify).await
    }

    async fn enroll_start(
        &self,
        finger_name: &str,
        #[zbus(header)] hdr: Header<'_>,
        #[zbus(connection)] conn: &Connection,
    ) -> Result<()> {
        let (_, identity) = self.claimed_by(&Self::sender(&hdr)?)?;
        let subtype = subtype_of(finger_name)
            .ok_or_else(|| FprintError::InvalidFingername(finger_name.to_owned()))?;
        let shared = self.shared.clone();
        let id = identity.clone();
        let existing = blocking::unblock(move || shared.lookup(&id)).await?;
        if existing.is_some_and(|u| u.fingers.iter().any(|f| f.subtype == subtype)) {
            return Err(FprintError::FingerAlreadyEnrolled(finger_name.to_owned()));
        }

        let conn = conn.clone();
        self.start_action(ActionKind::Enroll, move |shared, cancel| {
            let r = shared.with_device(|d| {
                d.enroll(&identity, subtype, &cancel, &mut |ev| {
                    let status = match ev {
                        EnrollEvent::StagePassed { .. } => "enroll-stage-passed",
                        EnrollEvent::RetryScan => "enroll-retry-scan",
                    };
                    emit_status(&conn, "EnrollStatus", status, false);
                })
            });
            let status = match r {
                Ok(EnrollResult::Completed { finger_dbid }) => {
                    log::info!("enrolled finger record {finger_dbid}");
                    "enroll-completed"
                }
                Ok(EnrollResult::Cancelled) => return,
                Err(e) => {
                    log::error!("enroll: {e}");
                    "enroll-failed"
                }
            };
            emit_status(&conn, "EnrollStatus", status, true);
        })
    }

    async fn enroll_stop(&self, #[zbus(header)] hdr: Header<'_>) -> Result<()> {
        self.claimed_by(&Self::sender(&hdr)?)?;
        self.stop_action(ActionKind::Enroll).await
    }

    /// Deprecated fprintd API: delete every print of `username` without a claim.
    async fn delete_enrolled_fingers(
        &self,
        username: &str,
        #[zbus(header)] hdr: Header<'_>,
        #[zbus(connection)] conn: &Connection,
    ) -> Result<()> {
        let (_, uid, name) = caller(conn, &hdr).await?;
        let identity = identity_for(&target_user(username, uid, &name)?)?;
        self.delete_user(identity).await
    }

    #[zbus(name = "DeleteEnrolledFingers2")]
    async fn delete_enrolled_fingers2(&self, #[zbus(header)] hdr: Header<'_>) -> Result<()> {
        let (_, identity) = self.claimed_by(&Self::sender(&hdr)?)?;
        self.delete_user(identity).await
    }

    async fn delete_enrolled_finger(
        &self,
        finger_name: &str,
        #[zbus(header)] hdr: Header<'_>,
    ) -> Result<()> {
        let (_, identity) = self.claimed_by(&Self::sender(&hdr)?)?;
        let subtype = subtype_of(finger_name)
            .ok_or_else(|| FprintError::InvalidFingername(finger_name.to_owned()))?;
        let shared = self.shared.clone();
        blocking::unblock(move || -> Result<()> {
            let user = shared.lookup(&identity)?;
            let finger = user
                .and_then(|u| u.fingers.into_iter().find(|f| f.subtype == subtype))
                .ok_or_else(|| FprintError::NoEnrolledPrints("finger not enrolled".into()))?;
            shared
                .with_device(|d| d.delete_record(finger.dbid))
                .map_err(|e| FprintError::PrintsNotDeleted(e.to_string()))
        })
        .await
    }

    #[zbus(property, name = "name")]
    fn name(&self) -> &str {
        "Synaptics Metallica MIS (06cb:009a)"
    }

    #[zbus(property, name = "num-enroll-stages")]
    fn num_enroll_stages(&self) -> i32 {
        NUM_ENROLL_STAGES
    }

    #[zbus(property, name = "scan-type")]
    fn scan_type(&self) -> &str {
        "press"
    }

    #[zbus(property, name = "finger-present")]
    fn finger_present(&self) -> bool {
        false
    }

    #[zbus(property, name = "finger-needed")]
    fn finger_needed(&self) -> bool {
        lock(&self.shared.state).action.is_some()
    }
}

impl FprintDevice {
    /// Delete the user record for `identity` (cascades to its fingers).
    async fn delete_user(&self, identity: SidIdentity) -> Result<()> {
        let shared = self.shared.clone();
        blocking::unblock(move || -> Result<()> {
            let user = shared
                .lookup(&identity)?
                .ok_or_else(|| FprintError::NoEnrolledPrints("no enrolled prints".into()))?;
            shared
                .with_device(|d| d.delete_record(user.dbid))
                .map_err(|e| FprintError::PrintsNotDeleted(e.to_string()))
        })
        .await
    }
}

// ---- main --------------------------------------------------------------------

fn main() -> std::process::ExitCode {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    match zbus::block_on(run()) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            log::error!("{e}");
            std::process::ExitCode::FAILURE
        }
    }
}

async fn run() -> zbus::Result<()> {
    let shared = Arc::new(Shared {
        state: Mutex::new(State::default()),
        dev: Mutex::new(DevSlot {
            device: None,
            last_used: Instant::now(),
        }),
    });
    std::thread::spawn({
        let s = shared.clone();
        move || s.idle_closer()
    });

    let _conn = zbus::connection::Builder::system()?
        .serve_at(MANAGER_PATH, Manager)?
        .serve_at(DEVICE_PATH, FprintDevice { shared })?
        .name(BUS_NAME)?
        .build()
        .await?;
    log::info!("serving {BUS_NAME}");
    std::future::pending::<()>().await;
    Ok(())
}
