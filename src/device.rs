// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! High-level, embeddable device API.
//!
//! [`Device`] wraps session setup, calibration, identify, enroll and
//! template-DB management behind one handle. Every wait for a finger
//! polls a caller-supplied `AtomicBool`, so long-running callers (the
//! fprintd D-Bus service, a lock screen that gives up when the user
//! types a password) can abort a scan cleanly.
//!
//! The CLI in `main.rs` predates this module and still drives the
//! protocol step by step for its diagnostic subcommands.

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crate::blobs::{GLOW_END_SCAN, GLOW_START_SCAN};
use crate::capture::{
    CaptureMode, average_interleaved, build_cmd_02, get_key_line, process_calibration_results,
};
use crate::db::{self, SidIdentity, User};
use crate::enroll::{
    ENROLL_MAGIC_LEN, build_enrollment_mode, build_enrollment_update,
    build_enrollment_update_start, make_finger_data,
};
use crate::protocol::CaptureStatus;
use crate::sensor_types::{FM_3367_001, FM_3367_001_PROG};
use crate::{
    Channel, Error, Result, TLS_FLASH_PARTITION, blobs, cache, crypto, dmi, handshake, pairing,
    parse_tls_flash, read_flash, send_init, split_status, tls_flash_ids, usb,
};

const KEY_CAL_LINE: usize = 0x38;
const CALIBRATION_ITERATIONS: usize = 3;
const LINES_PER_FRAME: u16 = 224;
const CALIBRATION_FRAMES: u16 = 3;
/// How often a blocked wait re-checks its cancel flag.
const POLL: Duration = Duration::from_millis(200);
/// Once the finger is down a capture completes in a few seconds.
const CAPTURE_TIMEOUT: Duration = Duration::from_secs(15);
/// Matcher verdicts and enrollment-update interrupts are near-instant.
const REPLY_TIMEOUT: Duration = Duration::from_secs(10);
/// Give up on an enrollment after this many presses without a final template.
const MAX_ENROLL_ATTEMPTS: u32 = 30;

/// Outcome of one [`Device::identify`] attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentifyResult {
    /// The press matched an enrolled finger.
    Match { user_dbid: u16, subtype: u16 },
    /// A good scan that matched no enrolled finger.
    NoMatch,
    /// The scan was unusable (too quick, off-centre, …): ask for another press.
    RetryScan,
    /// The cancel flag was raised while waiting.
    Cancelled,
}

/// Progress reported during [`Device::enroll`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnrollEvent {
    /// A press was accepted; `good` accepted presses so far.
    StagePassed { good: u32 },
    /// A press was rejected: ask for another.
    RetryScan,
}

/// Outcome of [`Device::enroll`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnrollResult {
    /// The finger record was written; `finger_dbid` is its DB id.
    Completed { finger_dbid: u16 },
    /// The cancel flag was raised; nothing was written.
    Cancelled,
}

enum Wait {
    Event(Vec<u8>),
    Cancelled,
    TimedOut,
}

enum Capture {
    Ok,
    Rejected,
    Cancelled,
}

/// An open, TLS-established, calibrated sensor.
pub struct Device {
    chan: Channel,
    session: handshake::Session,
    factory_cal_values: Vec<u8>,
    calib_data: Vec<u8>,
    stg_dbid: u16,
}

impl Device {
    /// Open the first supported sensor, establish the TLS session and
    /// load the saved calibration (calibrating and saving it if there
    /// is none yet).
    pub fn open() -> Result<Self> {
        let (mut chan, session) = establish_session()?;
        let factory_cal_values = fetch_factory_calibration_values(&mut chan, &session)?;
        if factory_cal_values.len() <= KEY_CAL_LINE {
            return Err(Error::PairingMalformed {
                reason: "factory_calibration_values too short",
            });
        }
        let mut dev = Self {
            chan,
            session,
            factory_cal_values,
            calib_data: Vec::new(),
            stg_dbid: 0,
        };
        dev.stg_dbid = dev.user_storage_dbid()?;

        let path = Path::new(cache::CALIB_DATA_PATH);
        match cache::load_calib_data(path) {
            Ok(c) => dev.calib_data = c,
            Err(_) => {
                log::info!("no saved calibration at {}; calibrating", path.display());
                dev.calibrate()?;
                if let Err(e) = cache::save_calib_data(path, &dev.calib_data) {
                    log::warn!("could not save calibration to {}: {e}", path.display());
                }
            }
        }
        Ok(dev)
    }

    /// Run the 3-pass calibration and keep the result for later captures.
    pub fn calibrate(&mut self) -> Result<()> {
        let mut buf: Vec<u8> = Vec::new();
        for _ in 0..CALIBRATION_ITERATIONS {
            let key_line = get_key_line(&FM_3367_001, KEY_CAL_LINE as u32, &buf);
            let pkt = build_cmd_02(
                CaptureMode::Calibrate,
                &FM_3367_001_PROG,
                &FM_3367_001,
                &key_line,
                CALIBRATION_FRAMES,
                LINES_PER_FRAME,
                0,
                &self.factory_cal_values,
                &buf,
            )?;
            let (status, _) = self.cmd(&pkt)?;
            if status != 0 {
                return Err(Error::DeviceStatus {
                    what: "calibrate",
                    status,
                });
            }
            let raw = self.chan.read_async()?;
            let cooked = average_interleaved(
                &raw,
                &FM_3367_001,
                u32::from(LINES_PER_FRAME),
                u32::from(CALIBRATION_FRAMES),
            );
            process_calibration_results(&mut buf, &cooked, FM_3367_001.bytes_per_line as usize);
        }
        self.calib_data = buf;
        Ok(())
    }

    /// Look up the user record for `identity`, if one exists.
    pub fn lookup_user(&mut self, identity: &SidIdentity) -> Result<Option<User>> {
        let (s, p) = self.cmd(&db::build_lookup_user(self.stg_dbid, identity))?;
        match s {
            0 => Ok(Some(db::parse_user(&p)?)),
            db::STATUS_NOT_FOUND => Ok(None),
            status => Err(Error::DeviceStatus {
                what: "lookup_user",
                status,
            }),
        }
    }

    /// Delete a record (cmd `0x48`). Deleting a user cascades to its fingers.
    pub fn delete_record(&mut self, dbid: u16) -> Result<()> {
        let resp = write_enable_then(&mut self.chan, &self.session, &db::build_del_record(dbid))?;
        let (status, _) = split_status(&resp)?;
        if status != 0 {
            return Err(Error::DeviceStatus {
                what: "delete_record",
                status,
            });
        }
        Ok(())
    }

    /// One identify attempt: wait for a press, capture it, run the
    /// on-device matcher. With `user = Some(dbid)` only that user's
    /// fingers are candidates (verify); `None` matches against every
    /// enrolled finger (identify). `on_finger` is called once the
    /// finger is detected.
    pub fn identify(
        &mut self,
        user: Option<u16>,
        cancel: &AtomicBool,
        on_finger: &mut dyn FnMut(),
    ) -> Result<IdentifyResult> {
        let _ = self.cmd(&GLOW_START_SCAN);
        let cap = self.capture(CaptureMode::Identify, cancel, on_finger);
        let _ = self.cmd(&GLOW_END_SCAN);
        match cap? {
            Capture::Cancelled => return Ok(IdentifyResult::Cancelled),
            Capture::Rejected => return Ok(IdentifyResult::RetryScan),
            Capture::Ok => {}
        }

        // cmd 0x5e <u8 2, u8 0xff, u16 storage, u16 user, u16 1, u16 0, u16 0>;
        // storage/user 0 = any.
        let (stg, usr) = match user {
            Some(u) => (self.stg_dbid, u),
            None => (0, 0),
        };
        let mut match_cmd = vec![0x5e, 0x02, 0xff];
        for v in [stg, usr, 1, 0, 0] {
            match_cmd.extend_from_slice(&v.to_le_bytes());
        }
        let (status, _) = self.cmd(&match_cmd)?;
        if status != 0 {
            let _ = self.cmd(&[0x62, 0, 0, 0, 0]);
            return Err(Error::DeviceStatus {
                what: "match",
                status,
            });
        }
        let verdict = match self.wait_int(&AtomicBool::new(false), Some(REPLY_TIMEOUT))? {
            Wait::Event(e) => e,
            _ => {
                let _ = self.cmd(&[0x62, 0, 0, 0, 0]);
                return Err(Error::Timeout {
                    what: "matcher verdict",
                });
            }
        };
        let result = match verdict.first() {
            Some(0x03) => self.fetch_match_result(),
            // 0x04 = matcher discarded the scan; 0x05 = no DB match.
            Some(0x04) => Ok(IdentifyResult::RetryScan),
            _ => Ok(IdentifyResult::NoMatch),
        };
        let _ = self.cmd(&[0x62, 0, 0, 0, 0]);
        result
    }

    /// Enroll `subtype` (ANSI-381 finger position) for `identity`,
    /// creating the user record if needed. Keeps asking for presses
    /// until the device emits a final template.
    pub fn enroll(
        &mut self,
        identity: &SidIdentity,
        subtype: u16,
        cancel: &AtomicBool,
        on_event: &mut dyn FnMut(EnrollEvent),
    ) -> Result<EnrollResult> {
        // End any enrollment left open by an earlier, interrupted run.
        let _ = self.cmd(&build_enrollment_mode(0));
        let (status, _) = self.cmd(&build_enrollment_mode(1))?;
        if status != 0 {
            return Err(Error::DeviceStatus {
                what: "create_enrollment",
                status,
            });
        }
        let gathered = self.enroll_presses(cancel, on_event);
        let _ = self.cmd(&build_enrollment_mode(0));
        let Some((template, tid)) = gathered? else {
            let _ = self.cmd(&GLOW_END_SCAN);
            return Ok(EnrollResult::Cancelled);
        };

        let user_dbid = match self.lookup_user(identity)? {
            Some(u) => u.dbid,
            None => {
                let cmd = db::build_new_record(
                    self.stg_dbid,
                    5, // User
                    self.stg_dbid,
                    &db::identity_to_bytes(identity),
                );
                self.new_record(&cmd, "new_user")?
            }
        };
        let finger_data = make_finger_data(subtype, &template, &tid);
        // Type 0xb = finger (the device stores it as 6 internally).
        let cmd = db::build_new_record(user_dbid, 0xb, self.stg_dbid, &finger_data);
        let finger_dbid = self.new_record(&cmd, "new_finger")?;
        let _ = self.wait_int(&AtomicBool::new(false), Some(REPLY_TIMEOUT))?;
        let _ = self.cmd(&GLOW_END_SCAN);
        Ok(EnrollResult::Completed { finger_dbid })
    }

    /// The press loop of [`Self::enroll`]. Returns `(template, tid)`, or
    /// `None` if cancelled. Mirrors python-validity `Sensor.enroll`.
    fn enroll_presses(
        &mut self,
        cancel: &AtomicBool,
        on_event: &mut dyn FnMut(EnrollEvent),
    ) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
        let mut template: Vec<u8> = Vec::new();
        let mut key: u32 = 0;
        let mut good: u32 = 0;
        for _ in 0..MAX_ENROLL_ATTEMPTS {
            let _ = self.cmd(&GLOW_START_SCAN);
            match self.capture(CaptureMode::Enroll, cancel, &mut || {})? {
                Capture::Cancelled => return Ok(None),
                Capture::Rejected => {
                    on_event(EnrollEvent::RetryScan);
                    let _ = self.cmd(&build_enrollment_mode(0));
                    continue;
                }
                Capture::Ok => {}
            }

            // enrollment_update_start (cmd 0x68) + its interrupt.
            let (s, p) = self.cmd(&build_enrollment_update_start(key))?;
            if s != 0 || p.len() < 4 {
                on_event(EnrollEvent::RetryScan);
                let _ = self.cmd(&build_enrollment_mode(0));
                continue;
            }
            key = u32::from_le_bytes([p[0], p[1], p[2], p[3]]);
            self.wait_int(&AtomicBool::new(false), Some(REPLY_TIMEOUT))?;

            // append_new_image: cmd 0x6b, interrupt, cmd 0x6b again.
            let update = build_enrollment_update(&template);
            let _ = write_enable_then(&mut self.chan, &self.session, &update)?;
            self.wait_int(&AtomicBool::new(false), Some(REPLY_TIMEOUT))?;
            let resp = write_enable_then(&mut self.chan, &self.session, &update)?;
            let (s, p) = split_status(&resp)?;
            if s != 0 || p.len() < 2 {
                on_event(EnrollEvent::RetryScan);
                let _ = self.cmd(&build_enrollment_mode(0));
                continue;
            }
            let body_len = usize::from(u16::from_le_bytes([p[0], p[1]]));
            let body = &p[2..(2 + body_len).min(p.len())];

            // Walk tagged chunks: 0 = next template, 3 = final tid.
            let mut walker = body;
            let mut tid: Option<Vec<u8>> = None;
            while walker.len() >= 4 {
                let tag = u16::from_le_bytes([walker[0], walker[1]]);
                let l = usize::from(u16::from_le_bytes([walker[2], walker[3]]));
                let chunk_size = ENROLL_MAGIC_LEN + l;
                if walker.len() < chunk_size {
                    break;
                }
                match tag {
                    0 => template = walker[..chunk_size].to_vec(),
                    3 => tid = Some(walker[ENROLL_MAGIC_LEN..chunk_size].to_vec()),
                    _ => {}
                }
                walker = &walker[chunk_size..];
            }

            good += 1;
            on_event(EnrollEvent::StagePassed { good });
            if let Some(tid) = tid {
                return Ok(Some((template, tid)));
            }
            let _ = self.cmd(&build_enrollment_mode(0));
        }
        Err(Error::Timeout {
            what: "enrollment (no final template)",
        })
    }

    /// Send cmd-02 for `mode`, then wait for start → finger → complete
    /// and check the scan quality. Always ends with cmd `0x04`
    /// (capture stop), like upstream's `finally:`.
    fn capture(
        &mut self,
        mode: CaptureMode,
        cancel: &AtomicBool,
        on_finger: &mut dyn FnMut(),
    ) -> Result<Capture> {
        let key_line = get_key_line(&FM_3367_001, KEY_CAL_LINE as u32, &self.calib_data);
        let pkt = build_cmd_02(
            mode,
            &FM_3367_001_PROG,
            &FM_3367_001,
            &key_line,
            CALIBRATION_FRAMES,
            LINES_PER_FRAME,
            self.factory_cal_values[KEY_CAL_LINE],
            &self.factory_cal_values,
            &self.calib_data,
        )?;
        let (status, _) = self.cmd(&pkt)?;
        if status != 0 {
            return Err(Error::DeviceStatus {
                what: "capture",
                status,
            });
        }
        let result = self.capture_events(cancel, on_finger);
        let _ = self.cmd(&[0x04]);
        result
    }

    fn capture_events(
        &mut self,
        cancel: &AtomicBool,
        on_finger: &mut dyn FnMut(),
    ) -> Result<Capture> {
        // Start event (b[0] == 0).
        match self.wait_int(cancel, None)? {
            Wait::Event(e) if e.first() == Some(&0x00) => {}
            Wait::Event(e) => {
                log::debug!("unexpected start interrupt {e:02x?}");
                return Ok(Capture::Rejected);
            }
            _ => return Ok(Capture::Cancelled),
        }
        // Finger down (b[0] == 2).
        loop {
            match self.wait_int(cancel, None)? {
                Wait::Event(e) if e.first() == Some(&0x02) => break,
                Wait::Event(e) => log::debug!("finger-wait interrupt {e:02x?}"),
                _ => return Ok(Capture::Cancelled),
            }
        }
        on_finger();
        // Capture complete (b[0] == 3 with bit 0x04 in b[2]).
        let deadline = Instant::now() + CAPTURE_TIMEOUT;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            match self.wait_int(cancel, Some(remaining))? {
                Wait::Event(e) if e.first() != Some(&0x03) => {
                    log::debug!("capture interrupted by {e:02x?}");
                    return Ok(Capture::Rejected);
                }
                Wait::Event(e) if e.len() >= 3 && e[2] & 0x04 != 0 => break,
                Wait::Event(_) => {}
                Wait::Cancelled => return Ok(Capture::Cancelled),
                Wait::TimedOut => return Ok(Capture::Rejected),
            }
        }
        // get_prg_status2: error == 0 means a usable scan.
        let (status, payload) = self.cmd(&[0x51, 0x00, 0x20, 0x00, 0x00])?;
        if status != 0 {
            return Ok(Capture::Rejected);
        }
        let cs = CaptureStatus::parse(&payload)?;
        if cs.error != 0 {
            log::debug!("scan rejected: error=0x{:08x}", cs.error);
            return Ok(Capture::Rejected);
        }
        Ok(Capture::Ok)
    }

    /// cmd `0x60` + TLV decode (tag 1 = user dbid, tag 3 = subtype).
    fn fetch_match_result(&mut self) -> Result<IdentifyResult> {
        let (status, payload) = self.cmd(&[0x60, 0x00, 0x00, 0x00, 0x00])?;
        if status != 0 || payload.len() < 2 {
            return Err(Error::DeviceStatus {
                what: "match result",
                status,
            });
        }
        let body_len = usize::from(u16::from_le_bytes([payload[0], payload[1]]));
        let mut p = &payload[2..(2 + body_len).min(payload.len())];
        let (mut user, mut subtype) = (None, None);
        while p.len() >= 4 {
            let tag = u16::from_le_bytes([p[0], p[1]]);
            let l = usize::from(u16::from_le_bytes([p[2], p[3]]));
            if p.len() < 4 + l {
                break;
            }
            let v = &p[4..4 + l];
            match (tag, l) {
                (1, 4) => user = Some(u32::from_le_bytes([v[0], v[1], v[2], v[3]])),
                (3, 2) => subtype = Some(u16::from_le_bytes([v[0], v[1]])),
                _ => {}
            }
            p = &p[4 + l..];
        }
        match (user, subtype) {
            (Some(u), Some(s)) => Ok(IdentifyResult::Match {
                user_dbid: u16::try_from(u).map_err(|_| Error::PairingMalformed {
                    reason: "user dbid out of range",
                })?,
                subtype: s,
            }),
            _ => Err(Error::PairingMalformed {
                reason: "malformed match payload",
            }),
        }
    }

    fn user_storage_dbid(&mut self) -> Result<u16> {
        let (status, p) = self.cmd(&[0x4b, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])?;
        if status != 0 {
            return Err(Error::DeviceStatus {
                what: "get_user_storage",
                status,
            });
        }
        let stg = db::parse_user_storage(&p)?.ok_or(Error::PairingMalformed {
            reason: "StgWindsor missing",
        })?;
        Ok(stg.dbid)
    }

    fn new_record(&mut self, cmd: &[u8], what: &'static str) -> Result<u16> {
        let resp = write_enable_then(&mut self.chan, &self.session, cmd)?;
        let (status, p) = split_status(&resp)?;
        if status != 0 || p.len() < 2 {
            return Err(Error::DeviceStatus { what, status });
        }
        Ok(u16::from_le_bytes([p[0], p[1]]))
    }

    fn cmd(&mut self, payload: &[u8]) -> Result<(u16, Vec<u8>)> {
        let resp = self.session.cmd(&mut self.chan, payload)?;
        let (s, p) = split_status(&resp)?;
        log::trace!("cmd {:02x} -> status {s:#06x}", payload.first().copied().unwrap_or(0));
        Ok((s, p.to_vec()))
    }

    /// Wait for an EP 0x83 interrupt, re-checking `cancel` every [`POLL`].
    fn wait_int(&mut self, cancel: &AtomicBool, timeout: Option<Duration>) -> Result<Wait> {
        let deadline = timeout.map(|t| Instant::now() + t);
        loop {
            if cancel.load(Ordering::Relaxed) {
                return Ok(Wait::Cancelled);
            }
            let slice = match deadline {
                Some(d) => {
                    let left = d.saturating_duration_since(Instant::now());
                    if left.is_zero() {
                        return Ok(Wait::TimedOut);
                    }
                    left.min(POLL)
                }
                None => POLL,
            };
            if let Some(e) = self.chan.wait_int_timeout(slice)? {
                log::trace!("int {e:02x?}");
                return Ok(Wait::Event(e));
            }
        }
    }
}

// ---- Session plumbing (shared with the CLI) ----

/// Open the sensor, run the boot prelude, and complete a TLS-PSK
/// handshake. Returns the active channel and session ready for app-data.
pub fn establish_session() -> Result<(Channel, handshake::Session)> {
    use nusb::MaybeFuture;

    let sensor = usb::Sensor::open_first()?;
    log::info!("opened: {}", sensor.info);

    // Idempotent cleanup: a USB-level reset on the chip clears any TLS
    // session state left behind by a previous (possibly killed) run.
    // On a freshly-plugged device this is a no-op.
    sensor.nusb().reset().wait()?;

    let mut chan = Channel::open(&sensor)?;
    let pairing_data = load_or_decrypt_pairing(&mut chan)?;

    send_init(&mut chan, &blobs::INIT_HARDCODED_9A)?;
    let est = handshake::run(
        &mut chan,
        &pairing_data.tls_cert,
        &pairing_data.priv_key,
        &pairing_data.ecdh_q,
    )?;
    Ok((chan, handshake::Session::new(est)))
}

/// Try the on-disk cache first; fall back to reading flash + AES-CBC
/// decrypt and write the cache for next time.
pub fn load_or_decrypt_pairing(chan: &mut Channel) -> Result<cache::PairingCache> {
    let host = dmi::HostId::read();
    let cache_path = Path::new(cache::DEFAULT_PATH);

    if let Ok(c) = cache::PairingCache::load(cache_path) {
        match c.check_host(&host.product_name, &host.product_serial) {
            Ok(()) => {
                log::debug!("pairing cache hit: {}", cache_path.display());
                return Ok(c);
            }
            Err(why) => {
                log::warn!("ignoring stale pairing cache ({why}); refreshing");
            }
        }
    }

    let buf = read_flash(chan, TLS_FLASH_PARTITION, 0, 0x1000)?;
    let blocks = parse_tls_flash(&buf)?;
    let keys = crypto::GwkKeys::derive(&host.product_name, &host.product_serial);

    let priv_blob = blocks
        .iter()
        .find(|b| b.id == tls_flash_ids::PRIV_KEY)
        .ok_or(Error::PairingMalformed {
            reason: "no priv-key block",
        })?;
    let cert_blob = blocks
        .iter()
        .find(|b| b.id == tls_flash_ids::TLS_CERT)
        .ok_or(Error::PairingMalformed {
            reason: "no TLS cert block",
        })?;
    let ecdh_blob = blocks
        .iter()
        .find(|b| b.id == tls_flash_ids::ECDH_Q)
        .ok_or(Error::PairingMalformed {
            reason: "no ECDH q block",
        })?;

    let priv_key = pairing::decrypt_priv(&priv_blob.body, &keys)?;
    let q = pairing::parse_ecdh(&ecdh_blob.body)?;

    let cached = cache::PairingCache {
        product_name: host.product_name,
        product_serial: host.product_serial,
        tls_cert: cert_blob.body.clone(),
        priv_key,
        ecdh_q: q,
    };
    if let Err(e) = cached.save(cache_path) {
        // EACCES means the file exists but is owned by another user
        // (the cache directory's group-write doesn't help us truncate
        // a foreign-owned file). Print the exact fix.
        if e.kind() == std::io::ErrorKind::PermissionDenied {
            log::warn!(
                "could not write pairing cache to {0} (Permission denied).\n\
                 \n\
                 The file exists but is owned by another user, so even though the\n\
                 directory is group-writable we can't truncate it. The session\n\
                 itself is fine — only the cache write failed.\n\
                 \n\
                 To make the cache user-writable (assumes you're in the `plugdev`\n\
                 group from packaging/install.sh):\n\
                     sudo chgrp plugdev {0}\n\
                     sudo chmod 0660 {0}\n\
                 Or just delete it and let the binary recreate it:\n\
                     sudo rm -f {0}\n",
                cache_path.display(),
            );
        } else {
            log::warn!(
                "could not write pairing cache to {}: {e}",
                cache_path.display()
            );
        }
    } else {
        log::info!("wrote pairing cache to {}", cache_path.display());
    }
    Ok(cached)
}

pub fn fetch_factory_calibration_values(
    chan: &mut Channel,
    session: &handshake::Session,
) -> Result<Vec<u8>> {
    let mut req = Vec::with_capacity(9);
    req.push(0x6f);
    req.extend_from_slice(&0x0e00u16.to_le_bytes());
    req.extend_from_slice(&0u16.to_le_bytes());
    req.extend_from_slice(&0u32.to_le_bytes());
    let resp = session.cmd(chan, &req)?;
    let (status, payload) = split_status(&resp)?;
    if status != 0 || payload.len() < 8 {
        return Err(Error::PairingMalformed {
            reason: "factory_bits(0x0e00) failed",
        });
    }
    let entries = u32::from_le_bytes(payload[4..8].try_into().unwrap()) as usize;
    let mut p = &payload[8..];
    let mut subtag3: Option<&[u8]> = None;
    for _ in 0..entries {
        if p.len() < 12 {
            break;
        }
        let len = u16::from_le_bytes([p[4], p[5]]) as usize;
        let subtag = u16::from_le_bytes([p[8], p[9]]);
        if p.len() < 12 + len {
            break;
        }
        if subtag == 3 {
            subtag3 = Some(&p[12..12 + len]);
        }
        p = &p[12 + len..];
    }
    let value = subtag3.ok_or(Error::PairingMalformed {
        reason: "no subtag=3 in factory_bits",
    })?;
    if value.len() < 4 {
        return Err(Error::PairingMalformed {
            reason: "factory_calibration_values too short",
        });
    }
    Ok(value[4..].to_vec())
}

/// `write_enable` followed by a single TLS command, with `call_cleanups`
/// in a "finally" position. Mirrors upstream's `db_write_enable` +
/// command + `call_cleanups()` triplet used by every flash-modifying
/// op (cmd 0x47 new-record, cmd 0x48 del-record, etc).
pub fn write_enable_then(
    chan: &mut Channel,
    session: &handshake::Session,
    cmd_payload: &[u8],
) -> Result<Vec<u8>> {
    use crate::blobs::DB_WRITE_ENABLE_9A;
    // Step 1: send the write-enable capsule. Status must be OK.
    let resp = session.cmd(chan, &DB_WRITE_ENABLE_9A)?;
    let (s, _) = split_status(&resp)?;
    if s != 0 {
        return Err(Error::PairingMalformed {
            reason: "db_write_enable rejected",
        });
    }
    // Step 2: send the actual command. Capture the result; we still
    // need to call_cleanups even on error.
    let result = session.cmd(chan, cmd_payload);
    // Step 3: cleanup (cmd 0x1a). Status 0x0491 = "nothing to commit"
    // is treated as OK per upstream `flash.py:115-120`.
    let cleanup = session.cmd(chan, &[0x1a]);
    if let Ok(rsp) = cleanup {
        let (s, _) = split_status(&rsp).unwrap_or((0xffff, &[]));
        if s != 0 && s != 0x0491 {
            log::warn!("call_cleanups returned status 0x{s:04x}");
        }
    }
    result
}
