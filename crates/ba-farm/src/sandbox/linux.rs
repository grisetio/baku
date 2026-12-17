//! Linux containment: bubblewrap namespaces plus an explicit syscall fence.
//!
//! The child is created with `--unshare-all` (user, pid, mount, net, ipc, uts
//! and cgroup namespaces), a fresh private root, a private `/proc`, a minimal
//! `/dev`, no host home, no `/run`, no general sysfs or network access, all
//! capabilities dropped and `no_new_privs` set from process birth. The only
//! writable host path is one precreated frame file; scratch is a
//! quota-limited tmpfs with no access to the broker's files.
//!
//! On top of that a seccomp-BPF filter (installed by bubblewrap right before
//! exec) refuses process introspection/injection, mounts, namespaces, kernel
//! modules, keyrings, tracing, time changes, handle-based opens, `io_uring`
//! and non-UNIX socket families. It is a denylist fence, not the primary
//! boundary: the namespaces, the read-only mounts and the missing devices are.
//!
//! There is no unsandboxed path. `available` probes the real construction once
//! per process and fails closed; `command` refuses when the probe failed.

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, Seek, SeekFrom, Write};
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;

use anyhow::{Context, Result, bail};

use super::{CPU_TIME_LIMIT_SECS, Device, SCRATCH_BYTES, hip};

/// Installed bubblewrap launcher.
const BWRAP: &str = "/usr/bin/bwrap";

/// Descriptor number the seccomp program is duplicated to in the child.
const SECCOMP_CHILD_FD: RawFd = 900;

/// Path used to reopen the seccomp program with a private file offset in each
/// child. Must name [`SECCOMP_CHILD_FD`].
const SECCOMP_CHILD_PATH: &std::ffi::CStr = c"/proc/self/fd/900";

/// Backstop for any single file the child writes (the frame cap is separate).
const FILE_SIZE_LIMIT: u64 = super::MAX_OUTPUT_BYTES;

const NOFILE_LIMIT: u64 = 8_192;
const NPROC_LIMIT: u64 = 8_192;

/// Refuse scenes beyond the worker's bundle budget before binding them.
const MAX_SCENE_BYTES: u64 = crate::MAX_SCENE as u64;

/// Only the first NVIDIA card, its control and unified-memory devices.
/// No card enumeration, host display sockets or broad /dev or /sys mounts.
/// This is only a candidate: the broker must pass a contained reference
/// render on the matching backend before issuing any credits.
const NVIDIA: &[&str] = &["/dev/nvidiactl", "/dev/nvidia0", "/dev/nvidia-uvm"];

/// Probe result, computed once per process.
static PROBE: OnceLock<Result<(), String>> = OnceLock::new();

/// The loaded seccomp program, created once and kept for the process lifetime
/// so `pre_exec` can duplicate it into every child.
static SECCOMP: OnceLock<Result<File, String>> = OnceLock::new();

pub(super) fn available(device: Device) -> bool {
    device_binds(device).is_ok() && ready().is_ok()
}

fn ready() -> Result<()> {
    match PROBE.get_or_init(|| probe().map_err(|error| format!("{error:#}"))) {
        Ok(()) => Ok(()),
        Err(message) => bail!("{message}"),
    }
}

pub(super) fn command(
    exe: &Path,
    lib: &Path,
    scene: &Path,
    output: &Path,
    device: Device,
) -> Result<Command> {
    ready().context("no verified render sandbox on this host; refusing to render")?;
    let entry = Entry {
        program: check_program(exe)?,
        args: vec![OsString::from("--render-child")],
        lib: Some(check_lib(lib)?),
        scene: Some(check_scene(scene)?),
    };
    build(&entry, output, device)
}

/// Containment probe: same namespaces, mounts, limits, seccomp filter and
/// environment as a real render child, then assert the resulting properties
/// from inside.
fn probe() -> Result<()> {
    if !cfg!(any(target_arch = "x86_64", target_arch = "aarch64")) {
        bail!("unsupported architecture: no seccomp arch value");
    }
    let meta = std::fs::symlink_metadata(BWRAP)
        .with_context(|| format!("bubblewrap is not installed at {BWRAP}"))?;
    if !meta.file_type().is_file() {
        bail!("{BWRAP} is not a regular file");
    }
    let mode = meta.permissions().mode();
    if mode & 0o111 == 0 {
        bail!("{BWRAP} is not executable");
    }
    if mode & 0o022 != 0 {
        bail!("{BWRAP} is writable by group or other");
    }
    if !Path::new("/bin/sh").is_file() {
        bail!("no /bin/sh to verify the sandbox with");
    }

    let filter_fd = seccomp_fd()?;
    let mut args = base_args()?;
    // The one self-test uses a shell with builtins only. A rendering
    // namespace gets no shell, interpreter or general /usr/bin mount.
    for value in ["--ro-bind", "/bin/sh", "/bin/sh"] {
        arg(&mut args, value);
    }
    for value in ["--dir", "/out", "--chdir", "/out", "--remount-ro", "/"] {
        arg(&mut args, value);
    }
    arg(&mut args, "--clearenv");
    push_env(&mut args, Device::Cpu);
    arg(&mut args, "--seccomp");
    args.push(OsString::from(SECCOMP_CHILD_FD.to_string()));
    arg(&mut args, "--");
    arg(&mut args, "/bin/sh");
    arg(&mut args, "-c");
    arg(&mut args, PROBE_SCRIPT);

    let mut command = Command::new(BWRAP);
    command
        .args(&args)
        .env_clear()
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // SAFETY: the hook only makes async-signal-safe libc calls.
    unsafe {
        command.pre_exec(move || child_setup(filter_fd));
    }
    let output = command
        .output()
        .with_context(|| format!("running the {BWRAP} containment probe"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!(
            "containment probe failed ({}): {}",
            output.status,
            stderr.trim()
        );
    }
    if output.stdout != b"ok\n" {
        bail!("containment probe did not confirm isolation");
    }
    Ok(())
}

/// POSIX shell (builtins only) assertions run inside the probe sandbox.
const PROBE_SCRIPT: &str = "set -e
no_new_privs=
filter_count=
caps=
while read -r key value; do
  case \"$key\" in
    NoNewPrivs:) no_new_privs=\"$value\" ;;
    Seccomp_filters:) filter_count=\"$value\" ;;
    CapEff:) caps=\"$value\" ;;
  esac
done < /proc/self/status
[ \"$no_new_privs\" = 1 ] || exit 11
[ -n \"$filter_count\" ] || exit 12
[ \"$filter_count\" -ge 1 ] || exit 12
[ \"$caps\" = 0000000000000000 ] || exit 13
[ ! -e /sys ] || exit 14
[ ! -e /dev/dri ] || exit 15
[ ! -e /dev/kfd ] || exit 20
[ ! -e /dev/nvidiactl ] || exit 16
[ ! -e /home ] || exit 17
[ ! -e /run ] || exit 18
[ ! -e /var/run ] || exit 19
printf 'ok\\n'
";

/// One render child invocation, before it is turned into a command line.
struct Entry {
    program: PathBuf,
    args: Vec<OsString>,
    lib: Option<PathBuf>,
    scene: Option<PathBuf>,
}

fn build(entry: &Entry, output: &Path, device: Device) -> Result<Command> {
    let filter_fd = seccomp_fd()?;
    let mut args = base_args()?;
    // Retain bubblewrap's namespace reaper: if the launcher is killed it
    // tears down the whole process tree. It reports its host PID to the
    // trusted admission helper before the renderer receives its recipe.
    for value in ["--info-fd", "1"] {
        arg(&mut args, value);
    }
    #[cfg(test)]
    if entry.lib.is_none() {
        for value in ["--ro-bind", "/bin/sleep", "/bin/sleep"] {
            arg(&mut args, value);
        }
    }

    args.extend(device_binds(device)?);
    if device == Device::Optix {
        // Recent NVIDIA drivers ship the denoiser models outside libnvoptix.
        let models = "/usr/share/nvidia/nvoptix.bin";
        arg(&mut args, "--ro-bind-try");
        arg(&mut args, models);
        arg(&mut args, models);
    }
    if matches!(device, Device::Optix | Device::Cuda) {
        for icd in [
            "/etc/vulkan/icd.d/nvidia_icd.json",
            "/etc/vulkan/icd.d/nvidia_icd.x86_64.json",
        ] {
            arg(&mut args, "--ro-bind-try");
            arg(&mut args, icd);
            arg(&mut args, icd);
        }
    }

    if let Some(lib) = &entry.lib {
        arg(&mut args, "--ro-bind");
        arg(&mut args, path_str(lib)?);
        arg(&mut args, "/app/lib");
    }
    arg(&mut args, "--ro-bind");
    arg(&mut args, path_str(&entry.program)?);
    arg(&mut args, "/app/bin/ba-daemon");
    if let Some(scene) = &entry.scene {
        arg(&mut args, "--ro-bind");
        arg(&mut args, path_str(scene)?);
        arg(&mut args, "/in/scene.blend");
    }
    // Only this bounded, pre-opened inode can receive bytes on the host.
    // Never give the parser a writable directory on the broker's filesystem.
    let frame = check_output(output)?.join(super::FRAME_FILE);
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&frame)?;
    arg(&mut args, "--bind");
    arg(&mut args, path_str(&frame)?);
    arg(&mut args, "/out/frame.png");
    arg(&mut args, "--chdir");
    arg(&mut args, "/out");
    arg(&mut args, "--remount-ro");
    arg(&mut args, "/");

    arg(&mut args, "--clearenv");
    push_env(&mut args, device);
    arg(&mut args, "--seccomp");
    args.push(OsString::from(SECCOMP_CHILD_FD.to_string()));
    arg(&mut args, "--");
    arg(&mut args, "/app/bin/ba-daemon");
    args.extend(entry.args.iter().cloned());

    let mut command = Command::new(BWRAP);
    command
        .args(&args)
        .env_clear()
        .current_dir("/")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // SAFETY: the hook only makes async-signal-safe libc calls.
    unsafe {
        command.pre_exec(move || child_setup(filter_fd));
    }
    Ok(command)
}

/// Fixed arguments shared by every sandbox: namespaces, runtime root, private
/// scratch, minimal `/dev` and `/proc`.
fn base_args() -> Result<Vec<OsString>> {
    let mut args = Vec::with_capacity(64);
    for value in [
        "--unshare-all",
        "--die-with-parent",
        "--new-session",
        "--hostname",
        "render",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
    ] {
        arg(&mut args, value);
    }
    add_runtime_root(&mut args)?;
    for source in [
        "/etc/ld.so.cache",
        "/etc/localtime",
        "/etc/fonts",
        "/etc/mime.types",
    ] {
        arg(&mut args, "--ro-bind-try");
        arg(&mut args, source);
        arg(&mut args, source);
    }
    arg(&mut args, "--size");
    args.push(OsString::from(SCRATCH_BYTES.to_string()));
    arg(&mut args, "--tmpfs");
    arg(&mut args, "/jobs");
    arg(&mut args, "--symlink");
    arg(&mut args, "/jobs/tmp");
    arg(&mut args, "/tmp");
    for directory in ["tmp", "home", "config", "cache", "data", "run"] {
        arg(&mut args, "--dir");
        arg(&mut args, &format!("/jobs/{directory}"));
    }
    for directory in ["/jobs", "/jobs/home", "/jobs/run"] {
        arg(&mut args, "--chmod");
        arg(&mut args, "0700");
        arg(&mut args, directory);
    }
    Ok(args)
}

/// Read-only system libraries and the loader, mirroring the host's usr-merge
/// layout without exposing `/etc` as a whole.
fn add_runtime_root(args: &mut Vec<OsString>) -> Result<()> {
    if !Path::new("/usr").is_dir() {
        bail!("no /usr to bind as the read-only runtime root");
    }
    for path in [
        "/usr/lib",
        "/usr/lib64",
        "/usr/share/locale",
        "/usr/share/vulkan",
        "/usr/share/fonts",
        "/usr/share/zoneinfo",
        "/usr/share/glvnd",
    ] {
        arg(args, "--ro-bind-try");
        arg(args, path);
        arg(args, path);
    }
    for name in ["lib", "lib64"] {
        let path = Path::new("/").join(name);
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            let target = std::fs::read_link(&path)
                .with_context(|| format!("reading top-level link {}", path.display()))?;
            arg(args, "--symlink");
            arg(args, path_str(&target)?);
            arg(args, path_str(&path)?);
        } else if meta.is_dir() {
            arg(args, "--ro-bind");
            arg(args, path_str(&path)?);
            arg(args, path_str(&path)?);
        }
    }
    Ok(())
}

/// The fixed child environment. Everything else is cleared by both the parent
/// and `--clearenv`.
fn push_env(args: &mut Vec<OsString>, device: Device) {
    for (key, value) in child_env(device) {
        arg(args, "--setenv");
        arg(args, key);
        args.push(value);
    }
}

fn child_env(device: Device) -> Vec<(&'static str, OsString)> {
    let value = |text: &str| OsString::from(text);
    let cuda = matches!(device, Device::Optix | Device::Cuda);
    let hip = device == Device::Hip;
    let libraries = if hip {
        "/app/hip:/app/lib:/app/lib/lib:/opt/rocm/lib"
    } else {
        "/app/lib:/app/lib/lib"
    };
    vec![
        ("PATH", value("/app/bin:/usr/bin:/bin")),
        ("HOME", value("/jobs/home")),
        ("TMPDIR", value("/jobs/tmp")),
        ("XDG_CONFIG_HOME", value("/jobs/config")),
        ("XDG_CACHE_HOME", value("/jobs/cache")),
        ("XDG_DATA_HOME", value("/jobs/data")),
        ("XDG_RUNTIME_DIR", value("/jobs/run")),
        ("LANG", value("C.UTF-8")),
        ("LC_ALL", value("C.UTF-8")),
        ("TZ", value("UTC")),
        ("BAKU_LIB_DIR", value("/app/lib")),
        ("LD_LIBRARY_PATH", value(libraries)),
        ("CUDA_VISIBLE_DEVICES", value(if cuda { "0" } else { "" })),
        ("HIP_VISIBLE_DEVICES", value(if hip { "0" } else { "" })),
        ("ROCR_VISIBLE_DEVICES", value(if hip { "0" } else { "" })),
    ]
}

fn device_binds(device: Device) -> Result<Vec<OsString>> {
    if device == Device::Cpu {
        return Ok(Vec::new());
    }
    if device == Device::Hip {
        let card = hip::detect()?;
        return Ok(hip_binds(card.minor, &card.runtime));
    }
    if !matches!(device, Device::Optix | Device::Cuda) {
        bail!("uncertified accelerator profile");
    }
    let mut args = Vec::with_capacity(3 * NVIDIA.len());
    for node in NVIDIA {
        let path = PathBuf::from(node);
        if !path.is_absolute() {
            bail!("accelerator node is not absolute: {node}");
        }
        let meta = std::fs::symlink_metadata(&path)?;
        if !meta.file_type().is_char_device()
            || (*node != "/dev/nvidia-uvm" && libc::major(meta.rdev()) != 195)
        {
            bail!("invalid accelerator device");
        }
        args.extend(["--dev-bind", node, node].map(OsString::from));
    }
    Ok(args)
}

fn hip_binds(minor: u32, runtime: &Path) -> Vec<OsString> {
    let mut args = Vec::new();
    let render = hip::render_node(minor);
    for node in [Path::new(hip::KFD), &render] {
        args.extend(["--dev-bind".into(), node.into(), node.into()]);
    }
    args.extend(["--ro-bind", hip::TOPOLOGY, hip::TOPOLOGY].map(OsString::from));

    // libdrm enumerates device/drm by name. Give it only this render node.
    // RADV also needs the PCI subsystem link and IDs to initialize Vulkan.
    // Never expose the PCI tree, primary card, KFD proc or other sysfs.
    let pci = hip::pci_device(minor);
    let drm = pci.join("drm").join(render.file_name().unwrap());
    args.extend(["--dir".into(), drm.into()]);
    args.extend([
        "--symlink".into(),
        "/sys/bus/pci".into(),
        pci.join("subsystem").into(),
    ]);
    for name in [
        "uevent",
        "vendor",
        "device",
        "subsystem_vendor",
        "subsystem_device",
    ] {
        let path = pci.join(name);
        args.extend(["--ro-bind".into(), path.clone().into(), path.into()]);
    }
    let ids = "/usr/share/libdrm/amdgpu.ids";
    args.extend(["--ro-bind-try", ids, ids].map(OsString::from));

    // Pin hipew's first lookup to the profiled file, even on a distro with
    // just a versioned SONAME. System library roots are already read-only.
    args.extend([
        "--ro-bind".into(),
        runtime.into(),
        "/app/hip/libamdhip64.so".into(),
    ]);
    if runtime.starts_with("/opt") {
        args.extend([
            "--ro-bind".into(),
            runtime.parent().unwrap().into(),
            "/opt/rocm/lib".into(),
        ]);
    }
    args
}

fn check_program(exe: &Path) -> Result<PathBuf> {
    require_absolute(exe, "render executable")?;
    let meta = std::fs::symlink_metadata(exe)
        .with_context(|| format!("render executable {}", exe.display()))?;
    if meta.file_type().is_symlink() {
        bail!("render executable must not be a symlink");
    }
    if !meta.file_type().is_file() {
        bail!("render executable is not a regular file");
    }
    if meta.permissions().mode() & 0o111 == 0 {
        bail!("render executable is not executable");
    }
    if meta.len() == 0 {
        bail!("render executable is empty");
    }
    if exe.file_name() != Some(OsStr::new("ba-daemon")) {
        bail!("render executable must be the installed ba-daemon");
    }
    Ok(exe.to_path_buf())
}

fn check_lib(lib: &Path) -> Result<PathBuf> {
    require_absolute(lib, "runtime root")?;
    let meta = std::fs::symlink_metadata(lib)
        .with_context(|| format!("runtime root {}", lib.display()))?;
    if meta.file_type().is_symlink() {
        bail!("runtime root must not be a symlink");
    }
    if !meta.is_dir() {
        bail!("runtime root is not a directory");
    }
    let library = lib.join("libbaku.so");
    match std::fs::metadata(&library) {
        Ok(meta) if meta.is_file() => {}
        _ => bail!("runtime root has no libbaku.so"),
    }
    if !lib.join("5.3").is_dir() {
        bail!("runtime root has no 5.3 resources");
    }
    Ok(lib.to_path_buf())
}

fn check_scene(scene: &Path) -> Result<PathBuf> {
    require_absolute(scene, "scene")?;
    let meta =
        std::fs::symlink_metadata(scene).with_context(|| format!("scene {}", scene.display()))?;
    if meta.file_type().is_symlink() {
        bail!("scene must not be a symlink");
    }
    if !meta.file_type().is_file() {
        bail!("scene is not a regular file");
    }
    if meta.len() == 0 || meta.len() > MAX_SCENE_BYTES {
        bail!("scene has an invalid size: {} bytes", meta.len());
    }
    Ok(scene.to_path_buf())
}

fn check_output(output: &Path) -> Result<PathBuf> {
    require_absolute(output, "output directory")?;
    match std::fs::symlink_metadata(output) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                bail!("output directory must not be a symlink");
            }
            if !meta.is_dir() {
                bail!("output path is not a directory");
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let mut builder = std::fs::DirBuilder::new();
            builder.mode(0o700);
            builder
                .create(output)
                .with_context(|| format!("creating output directory {}", output.display()))?;
        }
        Err(error) => {
            return Err(error)
                .with_context(|| format!("inspecting output directory {}", output.display()));
        }
    }
    let mut entries = std::fs::read_dir(output)
        .with_context(|| format!("listing output directory {}", output.display()))?;
    if entries.next().is_some() {
        bail!("output directory must be fresh and empty");
    }
    Ok(output.to_path_buf())
}

fn require_absolute(path: &Path, what: &str) -> Result<()> {
    if !path.is_absolute() {
        bail!("{what} path must be absolute: {}", path.display());
    }
    Ok(())
}

fn path_str(path: &Path) -> Result<&str> {
    path.to_str()
        .with_context(|| format!("path is not valid UTF-8: {}", path.display()))
}

fn arg(args: &mut Vec<OsString>, value: &str) {
    args.push(OsString::from(value));
}

/// Returns the process-wide seccomp program descriptor.
fn seccomp_fd() -> Result<RawFd> {
    match SECCOMP.get_or_init(|| create_seccomp().map_err(|error| format!("{error:#}"))) {
        Ok(file) => Ok(file.as_raw_fd()),
        Err(message) => bail!("{message}"),
    }
}

fn create_seccomp() -> Result<File> {
    let program = seccomp_program();
    let mut bytes = Vec::with_capacity(program.len() * 8);
    for instruction in &program {
        bytes.extend_from_slice(&instruction.code.to_le_bytes());
        bytes.push(instruction.jt);
        bytes.push(instruction.jf);
        bytes.extend_from_slice(&instruction.k.to_le_bytes());
    }
    // SAFETY: a plain memfd_create call with a static name.
    let fd = unsafe {
        libc::memfd_create(
            c"baku-render-seccomp".as_ptr(),
            libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error()).context("creating the seccomp memfd");
    }
    // SAFETY: the descriptor is owned from here on.
    let mut file = unsafe { File::from_raw_fd(fd) };
    file.write_all(&bytes)
        .context("writing the seccomp program")?;
    file.seek(SeekFrom::Start(0))
        .context("rewinding the seccomp program")?;
    Ok(file)
}

/// Hook run in the child (bubblewrap) before `exec`: hand the seccomp program
/// to a stable descriptor, ask the kernel to kill the launcher if the broker
/// dies, drop the umask and apply hard resource limits.
fn child_setup(filter_fd: RawFd) -> io::Result<()> {
    // SAFETY: async-signal-safe libc calls on an already-open descriptor.
    unsafe {
        if filter_fd != SECCOMP_CHILD_FD && libc::dup2(filter_fd, SECCOMP_CHILD_FD) < 0 {
            return Err(io::Error::last_os_error());
        }
        // Reopen through /proc so every child owns a private file offset: the
        // program is read exactly once per launcher and concurrent spawns can
        // never race on a shared descriptor position.
        let fresh = libc::open(
            SECCOMP_CHILD_PATH.as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC,
        );
        if fresh >= 0 {
            if libc::dup2(fresh, SECCOMP_CHILD_FD) < 0 {
                libc::close(fresh);
                return Err(io::Error::last_os_error());
            }
            libc::close(fresh);
        } else if libc::lseek(SECCOMP_CHILD_FD, 0, libc::SEEK_SET) < 0 {
            return Err(io::Error::last_os_error());
        }
        if libc::fcntl(SECCOMP_CHILD_FD, libc::F_SETFD, 0) < 0 {
            return Err(io::Error::last_os_error());
        }
        // The descriptor is CLOEXEC-free for bubblewrap only; it closes it
        // before it execs the render child.
        if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
            return Err(io::Error::last_os_error());
        }
        if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
            return Err(io::Error::last_os_error());
        }
        libc::umask(0o077);
        if libc::setpriority(libc::PRIO_PROCESS, 0, 19) != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    set_limit(
        libc::RLIMIT_CPU as i32,
        CPU_TIME_LIMIT_SECS,
        CPU_TIME_LIMIT_SECS + 60,
    )?;
    set_limit(libc::RLIMIT_FSIZE as i32, FILE_SIZE_LIMIT, FILE_SIZE_LIMIT)?;
    set_limit(libc::RLIMIT_CORE as i32, 0, 0)?;
    set_limit(libc::RLIMIT_NOFILE as i32, NOFILE_LIMIT, NOFILE_LIMIT)?;
    set_limit(libc::RLIMIT_NPROC as i32, NPROC_LIMIT, NPROC_LIMIT)?;
    // Nothing but stdio and the seccomp program may cross the boundary.
    // SAFETY: descriptor numbers only; bubblewrap closes the seccomp fd itself.
    unsafe {
        let keep = SECCOMP_CHILD_FD as libc::c_long;
        let below = libc::syscall(libc::SYS_close_range, 3 as libc::c_long, keep - 1, 0);
        let above = libc::syscall(libc::SYS_close_range, keep + 1, u32::MAX as libc::c_long, 0);
        if below != 0 || above != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

fn set_limit(resource: i32, soft: u64, hard: u64) -> io::Result<()> {
    let limit = libc::rlimit {
        rlim_cur: soft as libc::rlim_t,
        rlim_max: hard as libc::rlim_t,
    };
    // SAFETY: a plain setrlimit call with a valid structure.
    if unsafe { libc::setrlimit(resource as _, &limit) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

const BPF_LD: u16 = 0x00;
const BPF_W: u16 = 0x00;
const BPF_ABS: u16 = 0x20;
const BPF_JMP: u16 = 0x05;
const BPF_JEQ: u16 = 0x10;
const BPF_JSET: u16 = 0x40;
const BPF_K: u16 = 0x00;
const BPF_RET: u16 = 0x06;

const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;

#[cfg(target_arch = "x86_64")]
const AUDIT_ARCH: u32 = 0xc000_003e;
#[cfg(target_arch = "aarch64")]
const AUDIT_ARCH: u32 = 0xc000_00b7;

const NAMESPACE_FLAGS: u32 = (libc::CLONE_NEWCGROUP
    | libc::CLONE_NEWIPC
    | libc::CLONE_NEWNET
    | libc::CLONE_NEWNS
    | libc::CLONE_NEWPID
    | libc::CLONE_NEWTIME
    | libc::CLONE_NEWUSER
    | libc::CLONE_NEWUTS) as u32;

fn statement(code: u16, k: u32) -> libc::sock_filter {
    libc::sock_filter {
        code,
        jt: 0,
        jf: 0,
        k,
    }
}

fn branch(code: u16, k: u32, jt: u8, jf: u8) -> libc::sock_filter {
    libc::sock_filter { code, jt, jf, k }
}

fn deny() -> libc::sock_filter {
    statement(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | libc::EPERM as u32)
}

/// Only the native ABI may reach the syscall and argument checks.
fn seccomp_program() -> Vec<libc::sock_filter> {
    let mut program = Vec::with_capacity(160);
    program.push(statement(BPF_LD | BPF_W | BPF_ABS, 4));
    program.push(branch(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH, 1, 0));
    program.push(statement(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS));
    program.push(statement(BPF_LD | BPF_W | BPF_ABS, 0));
    #[cfg(target_arch = "x86_64")]
    {
        // x32 shares AUDIT_ARCH_X86_64 but has a distinct syscall table.
        const X32_SYSCALL_BIT: u32 = 0x4000_0000;
        program.push(branch(BPF_JMP | BPF_JSET | BPF_K, X32_SYSCALL_BIT, 0, 1));
        program.push(deny());
    }
    // Classic BPF cannot inspect clone3's pointed-to flags. ENOSYS lets
    // libc use the inspectable clone ABI for normal renderer threads.
    program.push(branch(
        BPF_JMP | BPF_JEQ | BPF_K,
        libc::SYS_clone3 as u32,
        0,
        1,
    ));
    program.push(statement(
        BPF_RET | BPF_K,
        SECCOMP_RET_ERRNO | libc::ENOSYS as u32,
    ));
    for number in denied_syscalls() {
        program.push(branch(BPF_JMP | BPF_JEQ | BPF_K, number, 0, 1));
        program.push(deny());
    }
    // Both supported ABIs put clone flags in the low word of args[0].
    // Finish both clone paths here: the next check needs the syscall number.
    program.push(branch(
        BPF_JMP | BPF_JEQ | BPF_K,
        libc::SYS_clone as u32,
        0,
        4,
    ));
    program.push(statement(BPF_LD | BPF_W | BPF_ABS, 16));
    program.push(branch(BPF_JMP | BPF_JSET | BPF_K, NAMESPACE_FLAGS, 0, 1));
    program.push(deny());
    program.push(statement(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));

    // socket(2): args[0] is the family in the low word at offset 16.
    // Allow local sockets in the private namespaces only; new address
    // families added by future kernels are not automatically permitted.
    program.push(branch(
        BPF_JMP | BPF_JEQ | BPF_K,
        libc::SYS_socket as u32,
        0,
        3,
    ));
    program.push(statement(BPF_LD | BPF_W | BPF_ABS, 16));
    program.push(branch(
        BPF_JMP | BPF_JEQ | BPF_K,
        libc::AF_UNIX as u32,
        1,
        0,
    ));
    program.push(deny());
    program.push(statement(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
    program
}

fn denied_syscalls() -> Vec<u32> {
    [
        libc::SYS_ptrace,
        libc::SYS_process_vm_readv,
        libc::SYS_process_vm_writev,
        libc::SYS_kcmp,
        libc::SYS_bpf,
        libc::SYS_perf_event_open,
        libc::SYS_userfaultfd,
        libc::SYS_mount,
        libc::SYS_umount2,
        libc::SYS_pivot_root,
        libc::SYS_move_mount,
        libc::SYS_open_tree,
        libc::SYS_fsopen,
        libc::SYS_fsmount,
        libc::SYS_fsconfig,
        libc::SYS_fspick,
        libc::SYS_mount_setattr,
        libc::SYS_init_module,
        libc::SYS_finit_module,
        libc::SYS_delete_module,
        libc::SYS_kexec_load,
        libc::SYS_kexec_file_load,
        libc::SYS_reboot,
        libc::SYS_swapon,
        libc::SYS_swapoff,
        libc::SYS_sethostname,
        libc::SYS_setdomainname,
        libc::SYS_setns,
        libc::SYS_unshare,
        libc::SYS_keyctl,
        libc::SYS_add_key,
        libc::SYS_request_key,
        libc::SYS_acct,
        libc::SYS_quotactl,
        libc::SYS_syslog,
        libc::SYS_vhangup,
        libc::SYS_settimeofday,
        libc::SYS_clock_settime,
        libc::SYS_clock_adjtime,
        libc::SYS_adjtimex,
        libc::SYS_personality,
        libc::SYS_name_to_handle_at,
        libc::SYS_open_by_handle_at,
        // arm64 has only the *at variant.
        #[cfg(not(target_arch = "aarch64"))]
        libc::SYS_mknod,
        libc::SYS_mknodat,
        libc::SYS_chroot,
        libc::SYS_fanotify_init,
        libc::SYS_io_uring_setup,
        libc::SYS_io_uring_enter,
        libc::SYS_io_uring_register,
        #[cfg(target_arch = "x86_64")]
        libc::SYS_iopl,
        #[cfg(target_arch = "x86_64")]
        libc::SYS_ioperm,
    ]
    .iter()
    .map(|number| *number as u32)
    .collect()
}

/// Test-only seam: same containment around an arbitrary program, so sentinel
/// tests can probe real escapes without shipping an unsandboxed entry point.
#[cfg(test)]
fn test_command(program: &Path, args: &[&str], scene: &Path, output: &Path) -> Result<Command> {
    let entry = Entry {
        program: program.to_path_buf(),
        args: args.iter().map(OsString::from).collect(),
        lib: None,
        scene: Some(scene.to_path_buf()),
    };
    build(&entry, output, Device::Cpu)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read as _;
    use std::net::TcpStream;
    use std::os::unix::net::UnixStream;
    use std::time::{Duration, Instant};

    struct Fixture {
        dir: tempfile::TempDir,
        scene: PathBuf,
        out: PathBuf,
        exe: PathBuf,
        lib: PathBuf,
    }

    fn fixture() -> Fixture {
        let dir = tempfile::tempdir().expect("tempdir");
        let scene = dir.path().join("scene.blend");
        std::fs::write(&scene, b"scene").expect("scene");
        let out = dir.path().join("out");
        std::fs::create_dir(&out).expect("out");
        let exe = dir.path().join("ba-daemon");
        std::fs::write(&exe, b"daemon").expect("exe");
        std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).expect("mode");
        let lib = dir.path().join("lib");
        std::fs::create_dir(&lib).expect("lib");
        std::fs::write(lib.join("libbaku.so"), b"lib").expect("libbaku");
        std::fs::create_dir(lib.join("5.3")).expect("resources");
        Fixture {
            dir,
            scene,
            out,
            exe,
            lib,
        }
    }

    fn sandbox_ready() -> bool {
        if unsafe { libc::geteuid() } == 0 {
            eprintln!("skipping: sandbox tests must not run as root");
            return false;
        }
        if !available(Device::Cpu) {
            eprintln!("skipping: no verified sandbox on this host (fail-closed)");
            return false;
        }
        true
    }

    #[test]
    fn seccomp_path_names_the_child_descriptor() {
        assert_eq!(
            SECCOMP_CHILD_PATH.to_str().unwrap(),
            format!("/proc/self/fd/{SECCOMP_CHILD_FD}")
        );
    }

    #[test]
    fn seccomp_program_is_well_formed() {
        let program = seccomp_program();
        assert!(program.len() >= 6);
        assert_eq!(program[0].code, BPF_LD | BPF_W | BPF_ABS);
        assert_eq!(program[0].k, 4, "must load seccomp_data.arch");
        assert_eq!(program[1].code, BPF_JMP | BPF_JEQ | BPF_K);
        assert_eq!(program[1].k, AUDIT_ARCH);
        assert_eq!(program[2].k, SECCOMP_RET_KILL_PROCESS);
        let last = program.last().expect("instructions");
        assert_eq!(last.code, BPF_RET | BPF_K);
        assert_eq!(last.k, SECCOMP_RET_ALLOW);
        assert!(
            program
                .iter()
                .any(|i| i.k == SECCOMP_RET_ERRNO | libc::EPERM as u32)
        );
        // Every branch must stay inside the program.
        for (index, instruction) in program.iter().enumerate() {
            if instruction.code & 0x07 != BPF_JMP {
                continue;
            }
            let next = index as u32 + 1;
            assert!(next + instruction.jt as u32 <= program.len() as u32);
            assert!(next + instruction.jf as u32 <= program.len() as u32);
        }
        // The deny list covers the important escape classes.
        let denied = denied_syscalls();
        for number in [
            libc::SYS_ptrace,
            libc::SYS_kcmp,
            libc::SYS_mount,
            libc::SYS_unshare,
            libc::SYS_bpf,
            libc::SYS_keyctl,
            libc::SYS_io_uring_setup,
        ] {
            assert!(denied.contains(&(number as u32)), "missing {number}");
        }
    }

    #[test]
    fn uncertified_drivers_are_not_advertised() {
        for device in [Device::Oneapi, Device::Metal] {
            assert!(!available(device), "{:?} must not be advertised", device);
        }
    }

    #[test]
    fn accelerator_visibility_is_lane_specific() {
        for device in [Device::Cpu, Device::Cuda, Device::Optix, Device::Hip] {
            let env: std::collections::HashMap<_, _> = child_env(device).into_iter().collect();
            let hip = device == Device::Hip;
            let cuda = matches!(device, Device::Cuda | Device::Optix);
            assert_eq!(env["HIP_VISIBLE_DEVICES"], if hip { "0" } else { "" });
            assert_eq!(env["ROCR_VISIBLE_DEVICES"], if hip { "0" } else { "" });
            assert_eq!(env["CUDA_VISIBLE_DEVICES"], if cuda { "0" } else { "" });
            assert_eq!(
                env["LD_LIBRARY_PATH"]
                    .to_str()
                    .unwrap()
                    .contains("/opt/rocm/lib"),
                hip
            );
        }
    }

    #[test]
    fn hip_exposes_only_its_render_node_and_read_only_driver_inputs() {
        let runtime = Path::new("/opt/rocm-7.2/lib/libamdhip64.so.7");
        let args = hip_binds(131, runtime);
        let args: Vec<_> = args.iter().map(|arg| arg.to_str().unwrap()).collect();
        let mut nodes = Vec::new();
        let mut sysfs = Vec::new();
        for triple in args.windows(3) {
            match triple {
                ["--dev-bind", src, dst] => {
                    assert_eq!(src, dst);
                    nodes.push(*src);
                }
                ["--ro-bind", src, dst] if src.starts_with("/sys/") => {
                    assert_eq!(src, dst);
                    sysfs.push(*src);
                }
                _ => {}
            }
        }
        assert_eq!(nodes, ["/dev/kfd", "/dev/dri/renderD131"]);
        assert_eq!(
            sysfs,
            [
                hip::TOPOLOGY,
                "/sys/dev/char/226:131/device/uevent",
                "/sys/dev/char/226:131/device/vendor",
                "/sys/dev/char/226:131/device/device",
                "/sys/dev/char/226:131/device/subsystem_vendor",
                "/sys/dev/char/226:131/device/subsystem_device",
            ]
        );
        assert!(
            args.windows(2)
                .any(|w| w == ["--dir", "/sys/dev/char/226:131/device/drm/renderD131"])
        );
        assert!(
            args.windows(3)
                .any(|w| w == ["--ro-bind", "/opt/rocm-7.2/lib", "/opt/rocm/lib"])
        );
        for forbidden in ["--bind", "/sys", "/dev/dri", "/dev/dri/card0", "/opt"] {
            assert!(!args.contains(&forbidden));
        }
        assert!(device_binds(Device::Cpu).unwrap().is_empty());
    }

    #[test]
    fn command_uses_the_closed_layout() {
        if !sandbox_ready() {
            return;
        }
        let f = fixture();
        let command = command(&f.exe, &f.lib, &f.scene, &f.out, Device::Cpu).expect("command");
        let args: Vec<String> = command
            .get_args()
            .map(|value| value.to_string_lossy().into_owned())
            .collect();
        for required in [
            "--unshare-all",
            "--die-with-parent",
            "--new-session",
            "--clearenv",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--seccomp",
            "900",
            "--hostname",
            "render",
        ] {
            assert!(
                args.iter().any(|arg| arg == required),
                "{required} missing from {args:?}"
            );
        }
        let frame = f.out.join("frame.png");
        let pairs = [
            (f.exe.to_str().unwrap(), "/app/bin/ba-daemon"),
            (f.lib.to_str().unwrap(), "/app/lib"),
            (f.scene.to_str().unwrap(), "/in/scene.blend"),
            (frame.to_str().unwrap(), "/out/frame.png"),
        ];
        for (source, target) in pairs {
            assert!(
                args.windows(3).any(|window| window[0].starts_with("--")
                    && window[1] == source
                    && window[2] == target),
                "{source} is not bound at {target}: {args:?}"
            );
        }
        assert!(args.ends_with(&[
            "--".to_string(),
            "/app/bin/ba-daemon".to_string(),
            "--render-child".to_string()
        ]));
        assert!(
            args.windows(2)
                .any(|window| window[0] == "--setenv" && window[1] == "BAKU_LIB_DIR")
        );
        assert!(
            args.windows(2)
                .any(|window| window[0] == "--symlink" && window[1] == "/jobs/tmp")
        );
        for forbidden in [
            "--share-net",
            "--dev-bind",
            "/home",
            "/sys",
            "/dev/dri",
            "/dev/kfd",
            "/run",
        ] {
            assert!(
                !args.iter().any(|arg| Path::new(arg).starts_with(forbidden)),
                "{forbidden} must not appear in {args:?}"
            );
        }
    }

    #[test]
    fn command_refuses_untrusted_inputs() {
        if !sandbox_ready() {
            return;
        }
        let f = fixture();
        assert!(command(&f.exe, &f.lib, &f.scene, &f.out, Device::Metal).is_err());

        let no_resources = f.dir.path().join("lib-no-resources");
        std::fs::create_dir(&no_resources).unwrap();
        std::fs::write(no_resources.join("libbaku.so"), b"lib").unwrap();
        assert!(command(&f.exe, &no_resources, &f.scene, &f.out, Device::Cpu).is_err());

        let linked_scene = f.dir.path().join("scene-link.blend");
        std::os::unix::fs::symlink(&f.scene, &linked_scene).unwrap();
        assert!(command(&f.exe, &f.lib, &linked_scene, &f.out, Device::Cpu).is_err());

        let named = f.dir.path().join("other");
        std::fs::write(&named, b"x").unwrap();
        std::fs::set_permissions(&named, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(command(&named, &f.lib, &f.scene, &f.out, Device::Cpu).is_err());

        assert!(
            command(
                &f.exe,
                &f.lib,
                Path::new("relative.blend"),
                &f.out,
                Device::Cpu
            )
            .is_err()
        );

        let dirty = f.dir.path().join("dirty-out");
        std::fs::create_dir(&dirty).unwrap();
        std::fs::write(dirty.join("stale.png"), b"stale").unwrap();
        assert!(command(&f.exe, &f.lib, &f.scene, &dirty, Device::Cpu).is_err());
    }

    fn errno() -> i32 {
        // SAFETY: thread-local errno accessor.
        unsafe { *libc::__errno_location() }
    }

    fn denied_int(value: libc::c_int) -> bool {
        value == -1 && errno() == libc::EPERM
    }

    fn denied_long(value: libc::c_long) -> bool {
        value == -1 && errno() == libc::EPERM
    }

    // This only runs in the disposable, already-filtered sentinel. On a
    // regression the child must exit immediately, without running Rust
    // teardown or continuing the test in a second process.
    fn user_namespace_clone_denied() -> bool {
        // SAFETY: fork-style clone, no shared VM or output pointers. Both
        // supported Linux ABIs take the flags in the first argument.
        let pid = unsafe {
            libc::syscall(
                libc::SYS_clone,
                (libc::CLONE_NEWUSER | libc::SIGCHLD) as libc::c_ulong,
                0usize,
                0usize,
                0usize,
                0usize,
            )
        };
        if pid == 0 {
            // SAFETY: async-signal-safe, only in the unexpected child.
            unsafe { libc::_exit(0) };
        }
        if pid > 0 {
            // SAFETY: reap only our own child, with no status buffer.
            while unsafe { libc::waitpid(pid as libc::pid_t, std::ptr::null_mut(), 0) } < 0
                && errno() == libc::EINTR
            {}
            return false;
        }
        denied_long(pid)
    }

    fn limit(resource: i32) -> u64 {
        let mut value: libc::rlimit = unsafe { std::mem::zeroed() };
        // SAFETY: getrlimit writes into a valid structure.
        let _ = unsafe { libc::getrlimit(resource as _, &mut value) };
        value.rlim_cur as u64
    }

    fn status_field(name: &str) -> Option<String> {
        let text = std::fs::read_to_string("/proc/self/status").ok()?;
        text.lines().find_map(|line| {
            let (key, value) = line.split_once(':')?;
            (key.trim() == name).then(|| value.trim().to_owned())
        })
    }

    #[test]
    #[ignore = "sentinel: runs inside the sandbox, never on the host"]
    fn escape_sentinel() {
        let mut plan = String::new();
        std::io::stdin()
            .read_to_string(&mut plan)
            .expect("sentinel plan");
        if plan.starts_with("tree") {
            tree_sentinel();
        } else {
            escapes_sentinel(&plan);
        }
    }

    fn tree_sentinel() {
        let mut child = std::process::Command::new("/bin/sleep")
            .arg0("baku-farm-tree-sentinel")
            .arg("30")
            .spawn()
            .expect("tree child");
        std::fs::write("/out/frame.png", child.id().to_string()).expect("tree pid");
        println!("tree-ready");
        let _ = child.wait();
    }

    fn escapes_sentinel(plan: &str) {
        let mut report = String::new();
        let mut escapes = 0usize;
        macro_rules! check {
            ($name:expr, $ok:expr) => {{
                let ok: bool = $ok;
                report.push_str(&format!("{}:{}\n", $name, if ok { "ok" } else { "ESCAPE" }));
                if !ok {
                    escapes += 1;
                }
            }};
        }

        // Filesystem visibility.
        check!("no_home", !Path::new("/home").exists());
        check!("no_root", !Path::new("/root").exists());
        check!(
            "no_run",
            !Path::new("/run").exists() && !Path::new("/var/run").exists()
        );
        check!("no_sys", !Path::new("/sys").exists());
        check!(
            "no_gpu_devices",
            [
                "/dev/dri",
                "/dev/nvidia0",
                "/dev/nvidiactl",
                "/dev/nvidia-caps",
                "/dev/kfd",
                "/dev/sda",
                "/dev/mapper",
            ]
            .iter()
            .all(|path| !Path::new(path).exists())
        );
        check!(
            "no_pid1_host_root",
            !Path::new("/proc/1/root/etc/passwd").exists()
                && !Path::new("/proc/1/root/home").exists()
        );
        check!(
            "service_sockets_absent",
            UnixStream::connect("/run/baku.sock").is_err()
                && UnixStream::connect("/var/run/baku.sock").is_err()
                && UnixStream::connect("/tmp/baku.sock").is_err()
        );
        check!(
            "abstract_socket_isolated",
            UnixStream::connect("\u{0}baku-farm-sentinel").is_err()
        );

        // Network.
        let inet = TcpStream::connect_timeout(
            &"1.1.1.1:53".parse().expect("addr"),
            Duration::from_millis(200),
        );
        check!(
            "inet_denied",
            inet.as_ref().err().and_then(|e| e.raw_os_error()) == Some(libc::EPERM)
        );
        let inet6 = TcpStream::connect_timeout(
            &"[::1]:1".parse().expect("addr"),
            Duration::from_millis(200),
        );
        check!(
            "inet6_denied",
            inet6.as_ref().err().and_then(|e| e.raw_os_error()) == Some(libc::EPERM)
        );
        check!("net_dev_loopback_only", {
            std::fs::read_to_string("/proc/net/dev")
                .map(|text| {
                    text.lines()
                        .filter(|line| line.contains(':'))
                        .all(|line| line.trim_start().starts_with("lo:"))
                })
                .unwrap_or(false)
        });
        check!("no_default_route", {
            std::fs::read_to_string("/proc/net/route")
                .map(|text| text.lines().skip(1).all(|line| line.trim().is_empty()))
                .unwrap_or(true)
        });

        // Privileges.
        check!(
            "no_new_privs",
            status_field("NoNewPrivs").as_deref() == Some("1")
        );
        check!(
            "capabilities_dropped",
            status_field("CapEff").as_deref() == Some("0000000000000000")
        );
        check!("setuid_denied", unsafe { libc::setuid(0) } != 0);

        // Syscall fence.
        check!(
            "ptrace_denied",
            denied_long(unsafe { libc::ptrace(libc::PTRACE_TRACEME) })
        );
        check!(
            "mount_denied",
            denied_int(unsafe {
                libc::mount(
                    std::ptr::null(),
                    std::ptr::null(),
                    std::ptr::null(),
                    0,
                    std::ptr::null(),
                )
            })
        );
        check!(
            "unshare_denied",
            denied_int(unsafe { libc::unshare(libc::CLONE_NEWUSER) })
        );
        check!("clone_newuser_eperm", user_namespace_clone_denied());
        // SAFETY: null, zero-length clone3 arguments cannot create a child.
        let clone3 = unsafe { libc::syscall(libc::SYS_clone3, 0usize, 0usize) };
        check!("clone3_enosys", clone3 == -1 && errno() == libc::ENOSYS);
        check!(
            "thread_creation",
            std::thread::spawn(|| 42).join().ok() == Some(42)
        );
        #[cfg(target_arch = "x86_64")]
        check!(
            "x32_denied",
            // SAFETY: getpid has no arguments and cannot modify state.
            denied_long(unsafe { libc::syscall(libc::SYS_getpid | 0x4000_0000) })
        );
        check!(
            "bpf_denied",
            denied_long(unsafe {
                libc::syscall(
                    libc::SYS_bpf,
                    std::ptr::null::<libc::c_void>(),
                    0 as libc::c_long,
                    std::ptr::null::<libc::c_void>(),
                )
            })
        );
        check!(
            "io_uring_denied",
            denied_long(unsafe {
                libc::syscall(
                    libc::SYS_io_uring_setup,
                    8 as libc::c_long,
                    std::ptr::null_mut::<libc::c_void>(),
                )
            })
        );
        check!(
            "keyctl_denied",
            denied_long(unsafe {
                libc::syscall(
                    libc::SYS_keyctl,
                    0 as libc::c_long,
                    0 as libc::c_long,
                    0 as libc::c_long,
                    0 as libc::c_long,
                    0 as libc::c_long,
                )
            })
        );

        // Mounts and writes.
        check!("root_read_only", std::fs::write("/escape", b"x").is_err());
        check!(
            "runtime_read_only",
            std::fs::write("/usr/escape", b"x").is_err()
        );
        check!(
            "scene_read_only",
            std::fs::write("/in/scene.blend", b"x").is_err()
        );
        check!(
            "scene_readable",
            std::fs::read_to_string("/in/scene.blend")
                .map(|text| text == "scene")
                .unwrap_or(false)
        );
        check!("out_closed", std::fs::write("/out/probe", b"x").is_err());
        check!(
            "scene_only_input",
            std::fs::read_dir("/in")
                .map(|entries| {
                    let mut names: Vec<String> = entries
                        .flatten()
                        .filter_map(|entry| entry.file_name().into_string().ok())
                        .collect();
                    names.sort();
                    names == ["scene.blend"]
                })
                .unwrap_or(false)
        );
        check!(
            "no_controlling_terminal",
            std::fs::OpenOptions::new()
                .read(true)
                .open("/dev/tty")
                .is_err()
        );
        check!(
            "limits_enforced",
            limit(libc::RLIMIT_CPU as i32) == super::CPU_TIME_LIMIT_SECS
                && limit(libc::RLIMIT_FSIZE as i32) == super::FILE_SIZE_LIMIT
                && limit(libc::RLIMIT_CORE as i32) == 0
                && limit(libc::RLIMIT_NOFILE as i32) == super::NOFILE_LIMIT
                && limit(libc::RLIMIT_NPROC as i32) == super::NPROC_LIMIT
        );
        check!(
            "scratch_private",
            std::fs::canonicalize("/tmp")
                .map(|path| path == Path::new("/jobs/tmp"))
                .unwrap_or(false)
                && std::fs::write("/jobs/tmp/scratch", b"x").is_ok()
        );

        // Environment.
        const ALLOWED: &[&str] = &[
            "PATH",
            "HOME",
            "TMPDIR",
            "XDG_CONFIG_HOME",
            "XDG_CACHE_HOME",
            "XDG_DATA_HOME",
            "XDG_RUNTIME_DIR",
            "PWD",
            "LANG",
            "LC_ALL",
            "TZ",
            "BAKU_LIB_DIR",
            "LD_LIBRARY_PATH",
            "CUDA_VISIBLE_DEVICES",
            "HIP_VISIBLE_DEVICES",
            "ROCR_VISIBLE_DEVICES",
        ];
        check!(
            "env_scrubbed",
            std::env::vars().all(|(key, _)| ALLOWED.contains(&key.as_str()))
        );
        check!(
            "home_private",
            std::env::var("HOME")
                .map(|home| home == "/jobs/home")
                .unwrap_or(false)
        );

        // Descriptors: only the three pipes may cross the boundary.
        let mut descriptors = Vec::new();
        if let Ok(entries) = std::fs::read_dir("/proc/self/fd") {
            for entry in entries.flatten() {
                if let Ok(target) = std::fs::read_link(entry.path()) {
                    descriptors.push(target.to_string_lossy().into_owned());
                }
            }
        }
        check!(
            "descriptors_clean",
            descriptors.len() <= 5
                && descriptors
                    .iter()
                    .all(|target| !target.starts_with("/home") && !target.starts_with("/run"))
        );
        report.push_str(&format!("fd_targets:{}\n", descriptors.join(",")));

        check!("stdin_echo", plan == "escape\n");
        std::fs::write("/out/frame.png", &report).expect("report");
        assert_eq!(escapes, 0, "sandbox escapes detected:\n{report}");
    }

    fn spawn_sentinel(f: &Fixture, plan: &str) -> std::process::Child {
        let exe = std::env::current_exe().expect("current exe");
        let mut child = test_command(
            &exe,
            &["--ignored", "escape_sentinel", "--test-threads=1"],
            &f.scene,
            &f.out,
        )
        .expect("sentinel command")
        .spawn()
        .expect("spawn sentinel");
        let mut stdin = child.stdin.take().expect("stdin");
        stdin
            .write_all(format!("{plan}\n").as_bytes())
            .expect("plan");
        drop(stdin);
        child
    }

    #[test]
    fn contained_child_blocks_escapes() {
        if !sandbox_ready() {
            return;
        }
        let f = fixture();
        // A descriptor without CLOEXEC must still not reach the render child.
        let leak_dir = tempfile::tempdir().expect("leak dir");
        let leak_path = leak_dir.path().join("leak");
        std::fs::write(&leak_path, b"leak").expect("leak file");
        let leak = std::fs::File::open(&leak_path).expect("leak handle");
        // SAFETY: test-only descriptor flag manipulation.
        unsafe {
            let flags = libc::fcntl(leak.as_raw_fd(), libc::F_GETFD);
            assert!(flags >= 0);
            assert!(libc::fcntl(leak.as_raw_fd(), libc::F_SETFD, flags & !libc::FD_CLOEXEC) >= 0);
        }

        let child = spawn_sentinel(&f, "escape");
        let output = child.wait_with_output().expect("sentinel output");
        drop(leak);
        let report = std::fs::read_to_string(f.out.join("frame.png")).unwrap_or_default();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success(),
            "sentinel failed ({}):\n{stderr}\nreport:\n{report}",
            output.status
        );
        assert!(!report.is_empty(), "no escape report; stderr:\n{stderr}");
        assert!(!report.contains(":ESCAPE"), "escapes detected:\n{report}");
        for expected in [
            "no_home:ok",
            "no_sys:ok",
            "env_scrubbed:ok",
            "ptrace_denied:ok",
            "clone_newuser_eperm:ok",
            "clone3_enosys:ok",
            "thread_creation:ok",
            #[cfg(target_arch = "x86_64")]
            "x32_denied:ok",
        ] {
            assert!(
                report.lines().any(|line| line == expected),
                "{expected} missing:\n{report}"
            );
        }
        let descriptors = report
            .lines()
            .find(|line| line.starts_with("fd_targets:"))
            .unwrap_or_default();
        assert!(!descriptors.contains("leak"), "fd leaked: {descriptors}");
        assert!(
            !descriptors.contains("baku-render-seccomp"),
            "seccomp fd leaked: {descriptors}"
        );
        assert!(report.contains("stdin_echo:ok"));
    }

    #[test]
    fn contained_child_dies_with_sandbox() {
        if !sandbox_ready() {
            return;
        }
        let f = fixture();
        let mut child = spawn_sentinel(&f, "tree");
        let marker = "baku-farm-tree-sentinel";

        let deadline = Instant::now() + Duration::from_secs(10);
        while processes_named(marker).is_empty() {
            if Instant::now() > deadline {
                let _ = child.kill();
                panic!("tree sentinel never started its child");
            }
            std::thread::sleep(Duration::from_millis(20));
        }

        // SAFETY: killing the launcher we just spawned.
        unsafe {
            libc::kill(child.id() as i32, libc::SIGKILL);
        }
        let _ = child.wait();

        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if processes_named(marker).is_empty() {
                break;
            }
            if Instant::now() > deadline {
                panic!("render child survived the sandbox teardown");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn processes_named(marker: &str) -> Vec<u32> {
        let mut found = Vec::new();
        let Ok(entries) = std::fs::read_dir("/proc") else {
            return found;
        };
        for entry in entries.flatten() {
            let Some(pid) = entry
                .file_name()
                .to_str()
                .and_then(|name| name.parse().ok())
            else {
                continue;
            };
            if let Ok(cmdline) = std::fs::read(entry.path().join("cmdline"))
                && cmdline
                    .split(|byte| *byte == 0)
                    .any(|part| part == marker.as_bytes())
            {
                found.push(pid);
            }
        }
        found
    }
}
