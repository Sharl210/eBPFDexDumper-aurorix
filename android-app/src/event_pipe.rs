//! Pipe plumbing for the privileged runner's event stream.
//!
//! The UI creates a pipe, hands the write end to the runner and keeps the read
//! end. `su -c` inherits the descriptor only when it is not close-on-exec, so the
//! write end is explicitly made inheritable before spawning and shut down in the
//! parent afterwards — otherwise the parent would hold its own write end open and
//! never observe end-of-stream.

use std::fs::File;
use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

/// One created pipe: the parent keeps `reader`, the child receives `writer_fd`.
pub struct EventPipe {
    reader: File,
}

impl EventPipe {
    /// Creates the pipe and returns it with the raw descriptor to hand to the child.
    ///
    /// The write end is returned as a raw descriptor on purpose: `Command` dups it
    /// into the child through `Stdio::from_raw_fd`-style ownership at spawn time.
    pub fn new() -> io::Result<(Self, RawFd)> {
        let mut fds = [0i32; 2];
        // SAFETY: `fds` is a two-element array, which is what pipe(2) expects.
        if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let (read_fd, write_fd) = (fds[0], fds[1]);
        // SAFETY: both descriptors are freshly created and owned by this function.
        let reader = unsafe { File::from_raw_fd(read_fd) };
        Ok((Self { reader }, write_fd))
    }

    /// Read end as a `File` for a frame reader thread.
    pub fn into_reader(self) -> File {
        self.reader
    }

    /// Read end for callers that keep the pipe alive separately.
    pub fn reader(&self) -> &File {
        &self.reader
    }
}

/// Clears close-on-exec on `fd` so the child process inherits it.
pub fn make_inheritable(fd: RawFd) -> io::Result<()> {
    // SAFETY: fcntl(2) with F_GETFD/F_SETFD on a descriptor we own.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    if flags & libc::FD_CLOEXEC != 0
        && unsafe { libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) } < 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Wraps the write end so `Stdio::from` can hand it to the child.
///
/// Ownership transfers to the child's `Command`: it is closed in the parent once
/// the spawn completes.
pub fn take_writer(fd: RawFd) -> OwnedFd {
    // SAFETY: the caller owns `fd` and transfers ownership exactly once.
    unsafe { OwnedFd::from_raw_fd(fd) }
}

/// Closes a descriptor this crate still owns after the child duplicated it.
///
/// `Command::spawn` does not take ownership of a raw descriptor that is only
/// re-opened inside the child shell, so the parent closes it explicitly once the
/// spawn succeeded.
pub fn close_raw(fd: RawFd) {
    if fd < 0 {
        return;
    }
    // SAFETY: the caller owns `fd` and has confirmed the child duplicated it.
    let _ = unsafe { libc::close(fd) };
}

/// Reads one frame using the core crate's framing rules.
pub fn read_frame(reader: &mut impl Read) -> io::Result<Option<Vec<u8>>> {
    ebpf_dex_dumper_aurorix::frame::read_frame(reader)
}

/// Raw descriptor of a `File`, for diagnostics and `fcntl` checks.
pub fn raw_fd(file: &File) -> RawFd {
    file.as_raw_fd()
}

#[cfg(test)]
mod tests {
    use super::{make_inheritable, EventPipe};
    use std::io::Write;
    use std::os::fd::{AsRawFd, FromRawFd};

    #[test]
    fn pipe_delivers_frames_end_to_end() {
        let (pipe, write_fd) = EventPipe::new().expect("pipe");
        make_inheritable(write_fd).expect("inherit");
        // SAFETY: `write_fd` is the write end of the pipe created above.
        let mut writer = unsafe { std::fs::File::from_raw_fd(write_fd) };
        ebpf_dex_dumper_aurorix::frame::write_frame(&mut writer, br#"{"event":"run_started"}"#)
            .expect("frame");
        writer.flush().expect("flush");
        // Dropping the only write end makes the next read observe end-of-stream.
        drop(writer);

        let mut reader = pipe.into_reader();
        let frame = super::read_frame(&mut reader)
            .expect("read")
            .expect("frame");
        assert_eq!(frame, br#"{"event":"run_started"}"#);
        assert!(super::read_frame(&mut reader).expect("clean end").is_none());
    }

    #[test]
    fn clears_close_on_exec() {
        let (pipe, write_fd) = EventPipe::new().expect("pipe");
        make_inheritable(write_fd).expect("inherit");
        // SAFETY: fcntl on a descriptor this test owns.
        let flags = unsafe { libc::fcntl(write_fd, libc::F_GETFD) };
        assert!(flags >= 0);
        assert_eq!(flags & libc::FD_CLOEXEC, 0);
        assert!(super::raw_fd(pipe.reader()) >= 0);
        drop(pipe);
        // The write end is owned by the raw descriptor; close it explicitly.
        // SAFETY: the descriptor is still open and owned by this test.
        unsafe { libc::close(write_fd) };
    }
}
