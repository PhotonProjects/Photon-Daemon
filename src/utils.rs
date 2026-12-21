//! Small shared helpers.

use std::sync::Once;

/// Tunes the system allocator for a long running, mostly idle daemon.
///
/// glibc creates up to 8 malloc arenas per core for multi-threaded programs,
/// which leaves a lot of retained memory around after bursts of work on the
/// blocking pool (archives, backups...). Two arenas are plenty here.
pub fn tune_allocator() {
    #[cfg(all(target_os = "linux", target_env = "gnu", not(feature = "mimalloc")))]
    // SAFETY: mallopt only adjusts allocator parameters; called before any
    // other thread is spawned.
    unsafe {
        libc::mallopt(libc::M_ARENA_MAX, 2);
    }
}

/// Returns freed heap memory to the operating system (glibc only).
///
/// The boot sequence calls it every 2 minutes on the blocking pool, since
/// trimming a large heap is not instantaneous.
pub fn release_memory() {
    #[cfg(all(target_os = "linux", target_env = "gnu", not(feature = "mimalloc")))]
    // SAFETY: malloc_trim is thread safe and has no preconditions.
    unsafe {
        libc::malloc_trim(0);
    }
}

/// Installs the process wide rustls crypto provider (ring). Idempotent.
///
/// `ring` is used on purpose: it builds without cmake/nasm and keeps the binary
/// small. Its lack of post-quantum key exchange is acceptable for Panel <-> node
/// traffic today.
#[allow(deprecated)]
pub fn init_crypto() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

/// Formats a byte count using binary units: `512 B`, `1.50 KiB`, up to PiB.
pub fn human_bytes(bytes: u64) -> String {
    const UNITS: [&str; 6] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
    let mut v = bytes as f64;
    let mut i = 0;
    while v >= 1024.0 && i < UNITS.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 { format!("{bytes} B") } else { format!("{v:.2} {}", UNITS[i]) }
}

/// Removes ANSI escape sequences (CSI and OSC) from a string.
///
/// Any other escape drops `ESC` and the character after it. An unterminated
/// sequence swallows the rest of the string. Borrows when there is nothing to
/// strip.
pub fn strip_ansi(s: &str) -> std::borrow::Cow<'_, str> {
    if !s.contains('\x1b') {
        return std::borrow::Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '\x1b' {
            out.push(c);
            continue;
        }
        match chars.peek() {
            Some('[') => {
                chars.next();
                // CSI: parameters then a final byte in 0x40..=0x7e.
                for c in chars.by_ref() {
                    if ('\x40'..='\x7e').contains(&c) {
                        break;
                    }
                }
            }
            Some(']') => {
                chars.next();
                // OSC: terminated by BEL or ESC \.
                while let Some(c) = chars.next() {
                    if c == '\x07' {
                        break;
                    }
                    if c == '\x1b' && chars.peek() == Some(&'\\') {
                        chars.next();
                        break;
                    }
                }
            }
            Some(_) => {
                chars.next();
            }
            None => {}
        }
    }
    std::borrow::Cow::Owned(out)
}

/// Sends a notification to systemd (`sd_notify`) when running as a
/// `Type=notify` service. Silently does nothing otherwise.
pub fn sd_notify(state: &str) {
    let Some(path) = std::env::var_os("NOTIFY_SOCKET") else { return };
    let path = path.to_string_lossy().to_string();
    let sock = match std::os::unix::net::UnixDatagram::unbound() {
        Ok(s) => s,
        Err(_) => return,
    };
    // `NOTIFY_SOCKET` is a filesystem path or, with a leading `@`, the name of
    // an abstract socket.
    if let Some(abstract_name) = path.strip_prefix('@') {
        use std::os::linux::net::SocketAddrExt;
        if let Ok(addr) = std::os::unix::net::SocketAddr::from_abstract_name(abstract_name.as_bytes()) {
            let _ = sock.send_to_addr(state.as_bytes(), &addr);
        }
    } else {
        let _ = sock.send_to(state.as_bytes(), &path);
    }
}

/// Drop guard running a closure when it goes out of scope.
///
/// Used to reset busy flags and remove temporary files on every exit path,
/// early returns and panics included. Bind it to a named variable (`_guard`):
/// `let _ = Defer::new(..)` runs the closure immediately.
pub struct Defer<F: FnOnce()>(Option<F>);

impl<F: FnOnce()> Defer<F> {
    pub fn new(f: F) -> Self {
        Self(Some(f))
    }
}

impl<F: FnOnce()> Drop for Defer<F> {
    fn drop(&mut self) {
        if let Some(f) = self.0.take() {
            f();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ansi() {
        assert_eq!(strip_ansi("\x1b[1;33mDone\x1b[0m (3.2s)!"), "Done (3.2s)!");
        assert_eq!(strip_ansi("\x1b]0;title\x07text"), "text");
        assert_eq!(strip_ansi("plain"), "plain");
    }

    #[test]
    fn bytes() {
        assert_eq!(human_bytes(512), "512 B");
        assert_eq!(human_bytes(1536), "1.50 KiB");
    }
}
