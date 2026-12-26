//! What SignalK gives a WASM plugin, behind a trait, so that everything above it also runs
//! natively. The clocks, the files and the random numbers come from WASI and are not here.

/// A host socket's number.
pub type Socket = i32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Connected {
    Yes,
    NotYet,
    /// The host has let the socket go: it was refused, or the other side closed it. What was
    /// waiting in it is lost.
    Gone,
}

pub trait Host {
    /// Any number, another at each call.
    fn random(&mut self) -> u32;
    fn debug(&mut self, text: &str);
    fn status(&mut self, text: &str);
    fn error(&mut self, text: &str);
    /// The JSON of a path of the own vessel, if it has a value.
    fn self_path(&mut self, path: &str) -> Option<String>;
    /// Start connecting to `address`, a name or an IP address. `None`: the host refused.
    fn connect(&mut self, address: &str, port: u16) -> Option<Socket>;
    fn connected(&mut self, socket: Socket) -> Connected;
    /// Hand over all of `bytes`. The host reports no failure here.
    fn send(&mut self, socket: Socket, bytes: &[u8]);
    /// The next chunk, cut to `buf`; 0 for "nothing now".
    fn receive(&mut self, socket: Socket, buf: &mut [u8]) -> usize;
    fn close(&mut self, socket: Socket);
}

#[cfg(target_family = "wasm")]
pub use signalk::SignalK;

#[cfg(target_family = "wasm")]
mod signalk {
    use super::{Connected, Host, Socket};

    #[link(wasm_import_module = "env")]
    unsafe extern "C" {
        fn sk_debug(ptr: *const u8, len: usize);
        fn sk_set_status(ptr: *const u8, len: usize);
        fn sk_set_error(ptr: *const u8, len: usize);
        fn sk_get_self_path(path: *const u8, path_len: usize, buf: *mut u8, max: usize) -> i32;
        fn sk_tcp_create() -> i32;
        fn sk_tcp_connect(socket: i32, addr: *const u8, addr_len: usize, port: u16) -> i32;
        fn sk_tcp_connected(socket: i32) -> i32;
        fn sk_tcp_set_line_buffering(socket: i32, enabled: i32) -> i32;
        fn sk_tcp_send(socket: i32, data: *const u8, len: usize) -> i32;
        fn sk_tcp_recv_raw(socket: i32, buf: *mut u8, max: usize) -> i32;
        fn sk_tcp_close(socket: i32);
    }

    /// SignalK's imports.
    pub struct SignalK;

    // SAFETY, for every call: each pointer and length is one live slice, and the host reads or
    // writes only inside it, before it returns.
    impl Host for SignalK {
        fn random(&mut self) -> u32 {
            getrandom::u32().unwrap_or(u32::MAX / 2)
        }
        fn debug(&mut self, text: &str) {
            unsafe { sk_debug(text.as_ptr(), text.len()) }
        }
        fn status(&mut self, text: &str) {
            unsafe { sk_set_status(text.as_ptr(), text.len()) }
        }
        fn error(&mut self, text: &str) {
            unsafe { sk_set_error(text.as_ptr(), text.len()) }
        }
        fn self_path(&mut self, path: &str) -> Option<String> {
            let mut buf = vec![0u8; 1024];
            let n =
                unsafe { sk_get_self_path(path.as_ptr(), path.len(), buf.as_mut_ptr(), buf.len()) };
            buf.truncate(usize::try_from(n).ok().filter(|n| *n > 0)?);
            String::from_utf8(buf).ok()
        }
        fn connect(&mut self, address: &str, port: u16) -> Option<Socket> {
            let socket = unsafe { sk_tcp_create() };
            if socket < 0 {
                return None;
            }
            // By default the host splits what it receives into lines of text.
            unsafe { sk_tcp_set_line_buffering(socket, 0) };
            let r = unsafe { sk_tcp_connect(socket, address.as_ptr(), address.len(), port) };
            if r < 0 {
                unsafe { sk_tcp_close(socket) };
                return None;
            }
            Some(socket)
        }
        fn connected(&mut self, socket: Socket) -> Connected {
            match unsafe { sk_tcp_connected(socket) } {
                1 => Connected::Yes,
                0 => Connected::NotYet,
                _ => Connected::Gone,
            }
        }
        fn send(&mut self, socket: Socket, bytes: &[u8]) {
            unsafe { sk_tcp_send(socket, bytes.as_ptr(), bytes.len()) };
        }
        fn receive(&mut self, socket: Socket, buf: &mut [u8]) -> usize {
            let n = unsafe { sk_tcp_recv_raw(socket, buf.as_mut_ptr(), buf.len()) };
            usize::try_from(n).unwrap_or(0).min(buf.len())
        }
        fn close(&mut self, socket: Socket) {
            unsafe { sk_tcp_close(socket) }
        }
    }
}
