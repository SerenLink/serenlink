//! What SignalK calls. Text comes in as a pointer and a length, in a buffer that SignalK got from
//! `allocate`; the plugin's own texts go into a buffer of the same kind.
//!
//! Every call goes through the one `Slot`. Whether the plugin runs, waits for its next restart or
//! has given up is the slot's to know and to say: nothing here answers SignalK differently for it.
use std::sync::OnceLock;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use crate::host::{Host, SignalK};
use crate::identity::Home;
use crate::settings::{SCHEMA, Settings};
use crate::shell::{Build, Slot};

const BUILD: Build = Build {
    trust_store: include_bytes!(concat!(env!("OUT_DIR"), "/trust-store")),
    dev_root: include_bytes!(concat!(env!("OUT_DIR"), "/dev-root")),
};
const ID: &str = "serenlink";
const NAME: &str = "SerenLink";
/// In the plugin's own file system, which SignalK keeps across updates of the plugin.
const HOME: &str = "/data/serenlink";

thread_local! {
    static SLOT: Slot = const { Slot::new() };
}

fn now_ms() -> u64 {
    static START: OnceLock<Instant> = OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_millis() as u64
}

fn utc_ms() -> u64 {
    let since = SystemTime::now().duration_since(UNIX_EPOCH);
    since.map_or(0, |d| d.as_millis() as u64)
}

/// SAFETY: the caller gives a live buffer of `len` bytes.
unsafe fn text<'a>(ptr: *const u8, len: usize) -> &'a str {
    let bytes = unsafe { std::slice::from_raw_parts(ptr, len) };
    std::str::from_utf8(bytes).unwrap_or("")
}

/// The bytes written, or `-n` if `text` needs `n` and there is less: SignalK then asks again with
/// `n`.
///
/// SAFETY: the caller gives a live buffer of `max` bytes.
unsafe fn give(text: &str, ptr: *mut u8, max: usize) -> i32 {
    let n = text.len() as i32;
    if text.len() > max {
        return -n;
    }
    unsafe { std::ptr::copy_nonoverlapping(text.as_ptr(), ptr, text.len()) };
    n
}

#[unsafe(no_mangle)]
pub extern "C" fn allocate(size: usize) -> *mut u8 {
    Box::into_raw(vec![0u8; size].into_boxed_slice()).cast()
}

/// # Safety
/// `ptr` came from `allocate(size)` and is not used again.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn deallocate(ptr: *mut u8, size: usize) {
    drop(unsafe { Box::from_raw(std::ptr::slice_from_raw_parts_mut(ptr, size)) });
}

/// # Safety
/// `ptr` is a buffer of `max` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn plugin_id(ptr: *mut u8, max: usize) -> i32 {
    unsafe { give(ID, ptr, max) }
}

/// # Safety
/// `ptr` is a buffer of `max` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn plugin_name(ptr: *mut u8, max: usize) -> i32 {
    unsafe { give(NAME, ptr, max) }
}

/// # Safety
/// `ptr` is a buffer of `max` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn plugin_schema(ptr: *mut u8, max: usize) -> i32 {
    unsafe { give(SCHEMA, ptr, max) }
}

/// # Safety
/// `ptr` is a buffer of `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn plugin_start(ptr: *const u8, len: usize) -> i32 {
    let config = unsafe { text(ptr, len) };
    let mut host = SignalK;
    let started = Settings::parse(config).and_then(|settings| {
        SLOT.with(|s| s.start(&mut host, BUILD, Home::new(HOME), settings, now_ms()))
    });
    match started {
        Ok(()) => 0,
        Err(e) => {
            host.error(&e);
            1
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn poll() -> i32 {
    let now = now_ms();
    SLOT.with(|s| s.enter(&mut SignalK, now, |shell, host| shell.poll(host, now)));
    0
}

/// # Safety
/// `ptr` is a buffer of `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn delta_handler(ptr: *const u8, len: usize) {
    let delta = unsafe { text(ptr, len) };
    let (now, utc) = (now_ms(), utc_ms());
    SLOT.with(|s| {
        s.enter(&mut SignalK, now, |shell, host| {
            shell.delta(host, delta, now, utc)
        })
    });
}

#[unsafe(no_mangle)]
pub extern "C" fn plugin_stop() -> i32 {
    SLOT.with(|s| s.stop(&mut SignalK, now_ms()));
    0
}
