//! Mandatory containment for `ba-daemon --render-child`.
//!
//! The render child is the only process that parses and evaluates a scene that
//! arrived from a paired peer, so it is confined from process birth and there
//! is deliberately **no unsandboxed fallback**: if the host cannot prove
//! containment, [`available`] reports no lane and the worker must refuse
//! leases instead of rendering.
//!
//! No peer chooses any path. The Linux namespace layout is:
//!
//! * `/app/bin/ba-daemon` - read-only runtime executable, invoked as
//!   `--render-child`,
//! * `/app/lib` - read-only Blender runtime root (with `5.3` resources and
//!   `lib/libbaku.so`), reachable through `LD_LIBRARY_PATH` and
//!   `BAKU_LIB_DIR`,
//! * `/in/scene.blend` - one read-only scene,
//! * `/out/frame.png` - the only writable host file, created by the broker,
//! * `/jobs` - quota-limited private scratch (also `TMPDIR`, `HOME` and the
//!   XDG directories).
//!
//! Everything else is absent: the host home directory, service sockets,
//! `/run`, external routes, unapproved devices and inherited file
//! descriptors. Only HIP sees any sysfs: the KFD topology and selected PCI
//! attributes, read-only. The environment is cleared to a fixed allowlist, the process
//! group is disposable, and the child dies with the broker. On macOS and
//! Windows the kernel confines one native job directory instead of mounting
//! it into a namespace. These launchers provide the paths to the bootstrap.
//!
//! A returned frame is read back through an anchored, no-follow handle with a
//! fixed name and a size cap; nothing the child writes can redirect that
//! read.

use std::io::Read;
use std::path::Path;
#[cfg(unix)]
use std::process::Command;

use anyhow::{Context, Result, bail};

use crate::Device;

#[cfg(target_os = "linux")]
pub mod hip;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
pub mod macos;
#[cfg(target_os = "windows")]
pub mod windows;

#[cfg(target_os = "linux")]
use linux as platform;
#[cfg(target_os = "macos")]
use macos as platform;
#[cfg(target_os = "windows")]
use windows as platform;

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
compile_error!("ba-farm render containment is only implemented for linux, macos and windows");

/// The single file name a render child may produce in its output directory.
pub const FRAME_FILE: &str = "frame.png";

/// Hard cap for one returned frame, enforced on read.
pub const MAX_OUTPUT_BYTES: u64 = ba_protocol::farm::WORKER_FILE_BYTES;

/// Render working set plus bounded space for the input mapping, loaded
/// scene and exact re-save. Input size is checked by the trusted launcher.
pub fn render_memory_limit(bytes: u64) -> u64 {
    (16 << 30)
        + 3 * bytes
            .min(crate::manifest::MAX_DATA)
            .next_multiple_of(1 << 20)
}

/// Hard cap for a returned frame's declared pixel count.
pub const MAX_OUTPUT_PIXELS: u64 = 64_000_000;

/// Size of the private, quota-limited scratch tmpfs at `/jobs`.
pub const SCRATCH_BYTES: u64 = ba_protocol::farm::WORKER_SCRATCH_BYTES;

/// CPU time limit (seconds) inherited by the child through `RLIMIT_CPU`.
pub const CPU_TIME_LIMIT_SECS: u64 = 3_600;

/// Builds the command for one restricted `ba-daemon --render-child`.
///
/// The caller writes the small local JSON job description to the child's
/// standard input. The returned command is already fully contained (namespaces,
/// mounts, privileges, syscalls, environment, limits) on platforms where
/// [`available`] is true; on every other platform this returns an error and
/// the caller must render locally or report `no_sandbox`.
///
/// `exe` is the installed daemon, `lib` the runtime root described in the
/// module docs, `scene` one verified scene copy and `output` a fresh, empty
/// directory that receives `frame.png`.
#[cfg(unix)]
pub fn command(
    exe: &Path,
    lib: &Path,
    scene: &Path,
    output: &Path,
    device: Device,
) -> Result<Command> {
    platform::command(exe, lib, scene, output, device)
}

/// Fails closed unless this host can demonstrably contain that device lane.
///
/// This checks launcher support only. A GPU broker must also complete the
/// contained kernel and reference-render probe before advertising work.
pub fn available(device: Device) -> bool {
    platform::available(device)
}

/// Reads the child's `/out/frame.png` through an anchored, no-follow handle.
///
/// `output` is the host directory that was bound at `/out`. The directory and
/// the file are opened without following links, the handle must be a
/// single-link regular file, and the size is capped at [`MAX_OUTPUT_BYTES`].
/// The bytes are only cheaply sanity checked here; the home side still decodes
/// them with a bounded PNG decoder.
pub fn read_output(output: &Path) -> Result<Vec<u8>> {
    if !output.is_absolute() {
        bail!("output directory must be absolute: {}", output.display());
    }
    let (file, size) = open_frame(output)?;
    if size == 0 || size > MAX_OUTPUT_BYTES {
        bail!("frame has an invalid size: {size} bytes");
    }
    let mut bytes = Vec::with_capacity(size as usize);
    // Read at most one byte past the cap so a growing file cannot escape it.
    std::io::Read::take(file, MAX_OUTPUT_BYTES + 1)
        .read_to_end(&mut bytes)
        .context("reading frame")?;
    if bytes.len() as u64 > MAX_OUTPUT_BYTES {
        bail!("frame exceeds the size cap");
    }
    check_png(&bytes)?;
    Ok(bytes)
}

/// Cheap header check before the bounded home-side decoder runs.
fn check_png(bytes: &[u8]) -> Result<()> {
    const SIGNATURE: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];
    if bytes.len() < 33 || bytes[..8] != SIGNATURE {
        bail!("output is not a PNG");
    }
    if u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]) != 13
        || &bytes[12..16] != b"IHDR"
    {
        bail!("PNG does not start with IHDR");
    }
    let width = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]) as u64;
    let height = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]) as u64;
    if width == 0 || height == 0 || width.saturating_mul(height) > MAX_OUTPUT_PIXELS {
        bail!("PNG dimensions are out of range: {width}x{height}");
    }
    let (depth, color, compression, filter, interlace) =
        (bytes[24], bytes[25], bytes[26], bytes[27], bytes[28]);
    if !matches!(depth, 8 | 16)
        || !matches!(color, 0 | 2 | 4 | 6)
        || compression != 0
        || filter != 0
        || interlace > 1
    {
        bail!("unsupported PNG header");
    }
    Ok(())
}

#[cfg(unix)]
fn open_frame(output: &Path) -> Result<(std::fs::File, u64)> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;

    let dir = CString::new(output.as_os_str().as_bytes())
        .with_context(|| format!("output path contains NUL: {}", output.display()))?;
    // SAFETY: plain libc calls on valid, NUL-terminated paths.
    let dir_fd = unsafe {
        libc::open(
            dir.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
        )
    };
    if dir_fd < 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("opening output directory {}", output.display()));
    }
    // SAFETY: the descriptor is owned from here on.
    let dir_fd = unsafe { OwnedFd::from_raw_fd(dir_fd) };
    let name = CString::new(FRAME_FILE).expect("frame name is static");
    // SAFETY: dir_fd is live and name is NUL-terminated.
    let fd = unsafe {
        libc::openat(
            dir_fd.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("opening {FRAME_FILE} in {}", output.display()));
    }
    // SAFETY: the descriptor is owned from here on.
    let file = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(fd) });
    let meta = file.metadata().context("inspecting frame handle")?;
    if !meta.file_type().is_file() {
        bail!("{FRAME_FILE} is not a regular file");
    }
    if meta.nlink() != 1 {
        bail!("{FRAME_FILE} is not a single-link regular file");
    }
    let size = meta.len();
    Ok((file, size))
}

#[cfg(windows)]
use windows::open_frame;

#[cfg(test)]
mod tests {
    use super::*;

    fn png(width: u32, height: u32) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(33);
        bytes.extend_from_slice(&[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a]);
        bytes.extend_from_slice(&13u32.to_be_bytes());
        bytes.extend_from_slice(b"IHDR");
        bytes.extend_from_slice(&width.to_be_bytes());
        bytes.extend_from_slice(&height.to_be_bytes());
        bytes.extend_from_slice(&[8, 6, 0, 0, 0]);
        bytes.extend_from_slice(&[0, 0, 0, 0]);
        bytes
    }

    #[test]
    fn reads_a_plain_frame() {
        let dir = tempfile::tempdir().expect("tempdir");
        let frame = png(4, 2);
        std::fs::write(dir.path().join(FRAME_FILE), &frame).expect("frame");
        assert_eq!(read_output(dir.path()).expect("read"), frame);
    }

    #[test]
    fn rejects_relative_and_missing() {
        assert!(read_output(Path::new("out")).is_err());
        let dir = tempfile::tempdir().expect("tempdir");
        assert!(read_output(dir.path()).is_err());
    }

    #[test]
    fn rejects_non_png_payloads() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join(FRAME_FILE), b"<html>").expect("frame");
        assert!(read_output(dir.path()).is_err());

        let huge = png(65_536, 65_536);
        std::fs::write(dir.path().join(FRAME_FILE), &huge).expect("frame");
        assert!(read_output(dir.path()).is_err());

        let mut bad = png(4, 2);
        bad[24] = 1;
        std::fs::write(dir.path().join(FRAME_FILE), &bad).expect("frame");
        assert!(read_output(dir.path()).is_err());
    }

    #[test]
    fn rejects_oversized_frames() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = std::fs::File::create(dir.path().join(FRAME_FILE)).expect("frame");
        file.set_len(MAX_OUTPUT_BYTES + 1).expect("size");
        assert!(read_output(dir.path()).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn rejects_links_and_directories() {
        let dir = tempfile::tempdir().expect("tempdir");
        let real = dir.path().join("real.png");
        std::fs::write(&real, png(4, 2)).expect("real");
        std::os::unix::fs::symlink(&real, dir.path().join(FRAME_FILE)).expect("link");
        assert!(read_output(dir.path()).is_err());

        std::fs::remove_file(dir.path().join(FRAME_FILE)).expect("unlink");
        std::fs::create_dir(dir.path().join(FRAME_FILE)).expect("dir");
        assert!(read_output(dir.path()).is_err());

        std::fs::remove_dir(dir.path().join(FRAME_FILE)).expect("rmdir");
        std::fs::write(dir.path().join("real.png"), png(4, 2)).unwrap();
        std::fs::hard_link(&real, dir.path().join(FRAME_FILE)).expect("hard link");
        assert!(read_output(dir.path()).is_err());
    }
}
