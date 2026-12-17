//! Linux containment: bubblewrap namespaces plus an explicit syscall fence.
//!
//! The child is created with `--unshare-all` (user, pid, mount, net, ipc, uts
//! and cgroup namespaces), a fresh private root, a private `/proc`, a minimal
//! `/dev`, no host home, no `/run`, no `/sys` and no network interfaces, all
//! capabilities dropped and `no_new_privs` set from process birth. The only
//! writable host path is one precreated frame file; scratch is a
//! quota-limited tmpfs with no access to the broker's files.
//!
//! The read-only runtime is the host's FHS library trees where they exist.
//! Hosts without them (NixOS, Guix, custom root-owned prefixes) get the
//! program's ELF64 dependency closure instead, one verified root-owned file
//! at a time: never a store root, a package directory or `/run`.
//!
//! On top of that a seccomp-BPF filter (installed by bubblewrap right before
//! exec) refuses process introspection/injection, mounts, namespaces, kernel
//! modules, keyrings, tracing, time changes, handle-based opens, `io_uring`
//! and non-UNIX socket families. It is a denylist fence, not the primary
//! boundary: the namespaces, the read-only mounts and the missing devices are.
//!
//! There is no unsandboxed path. `available` probes the real construction once
//! per process and fails closed; `command` refuses when the probe failed.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ffi::{OsStr, OsString};
use std::fs::{File, Metadata};
use std::io::{self, Read as _, Seek, SeekFrom, Write};
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Mutex, OnceLock};

use anyhow::{Context, Result, bail};

use super::elf::{ElfError, ElfInfo, parse_elf64};
use super::{CPU_TIME_LIMIT_SECS, Device, SCRATCH_BYTES};

/// Fixed system locations of bubblewrap, in order. An existing candidate
/// that fails verification is a hard refusal, never a reason to keep looking.
const BWRAP_CANDIDATES: [&str; 4] = [
    "/usr/bin/bwrap",
    "/run/wrappers/bin/bwrap",
    "/run/current-system/sw/bin/bwrap",
    "/run/current-system/profile/bin/bwrap",
];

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

/// Same limit as the kernel's `MAXSYMLINKS`.
const MAX_SYMLINK_HOPS: usize = 40;
const MAX_PATH_BYTES: usize = 4096;

/// Bounds for one runtime closure walk.
const MAX_OBJECTS: usize = 256;
const MAX_EDGES: usize = 4096;
const MAX_BINDS: usize = 512;

/// Child directory for verified libraries that have no reachable path of
/// their own in the namespace. Listed last in `LD_LIBRARY_PATH` when used.
const SYSLIB: &str = "/app/syslib";

/// Host trees bound at the same path when present.
const USR_TREES: [&str; 7] = [
    "/usr/lib",
    "/usr/lib64",
    "/usr/share/locale",
    "/usr/share/vulkan",
    "/usr/share/fonts",
    "/usr/share/zoneinfo",
    "/usr/share/glvnd",
];
const ETC_FILES: [&str; 4] = [
    "/etc/ld.so.cache",
    "/etc/localtime",
    "/etc/fonts",
    "/etc/mime.types",
];

/// Library roots an FHS loader reaches through the runtime mounts.
const FHS_LIB_ROOTS: [&str; 4] = ["/lib", "/lib64", "/usr/lib", "/usr/lib64"];

#[cfg(target_arch = "x86_64")]
const MULTIARCH: &str = "x86_64-linux-gnu";
#[cfg(target_arch = "aarch64")]
const MULTIARCH: &str = "aarch64-linux-gnu";

/// Namespace paths no closure file may be bound at or below.
const RESERVED: [&str; 13] = [
    "/proc", "/dev", "/jobs", "/tmp", "/in", "/out", "/home", "/root", "/sys", "/run", "/var/run",
    "/app/bin", "/app/lib",
];

/// Namespace trees that only exist inside the sandbox; a search path there
/// never finds a host file.
const SANDBOX_ONLY: [&str; 6] = ["/proc", "/dev", "/jobs", "/tmp", "/in", "/out"];

/// Real loader behind NixOS `programs.nix-ld` when `NIX_LD` is not set.
const NIX_LD_LOADER: &str = "/run/current-system/sw/share/nix-ld/lib/ld.so";

/// NixOS driver tree. Only verified files from it are bound, never the tree.
const OPENGL_DRIVER: &str = "/run/opengl-driver";
const VULKAN_ICDS: &str = "/etc/vulkan/icd.d";
const NVIDIA_ICDS: [&str; 2] = ["nvidia_icd.json", "nvidia_icd.x86_64.json"];
const NVIDIA_LIBS: [&str; 5] = [
    "libcuda.so.1",
    "libnvidia-ptxjitcompiler.so.1",
    "libnvoptix.so.1",
    "libnvidia-rtcore.so.1",
    "libnvidia-gpucomp.so.1",
];
const NVOPTIX_MODELS: &str = "/usr/share/nvidia/nvoptix.bin";
const MAX_ICD_BYTES: u64 = 64 << 10;

/// Cached containment probe result. Revalidated against the launcher inode on
/// every check so an upgraded or replaced `bwrap` triggers a fresh probe.
struct ProbeCache(Mutex<Option<Result<VerifiedLauncher, String>>>);

impl ProbeCache {
    const fn new() -> Self {
        Self(Mutex::new(None))
    }

    fn get(
        &self,
        check: impl Fn(&VerifiedLauncher) -> Result<()>,
        run_probe: impl FnOnce() -> Result<VerifiedLauncher>,
    ) -> Result<VerifiedLauncher> {
        let mut guard = self.0.lock().unwrap_or_else(|poison| poison.into_inner());
        match guard.as_ref() {
            Some(Ok(launcher)) if check(launcher).is_ok() => return Ok(launcher.clone()),
            Some(Err(message)) => bail!("{message}"),
            Some(Ok(_)) | None => {}
        }
        let fresh = run_probe().map_err(|error| format!("{error:#}"));
        let result = match &fresh {
            Ok(launcher) => Ok(launcher.clone()),
            Err(message) => Err(anyhow::anyhow!("{message}")),
        };
        *guard = Some(fresh);
        result
    }
}

/// Probe result, revalidated against the cached launcher inode.
static PROBE: ProbeCache = ProbeCache::new();

/// The loaded seccomp program, created once and kept for the process lifetime
/// so `pre_exec` can duplicate it into every child.
static SECCOMP: OnceLock<Result<File, String>> = OnceLock::new();

pub(super) fn available(device: Device) -> bool {
    device_binds(device).is_ok() && ready().is_ok()
}

fn ready() -> Result<VerifiedLauncher> {
    PROBE.get(revalidate, probe)
}

pub(super) fn command(
    exe: &Path,
    lib: &Path,
    scene: &Path,
    output: &Path,
    device: Device,
) -> Result<Command> {
    if !available(device) {
        bail!("no verified render sandbox on this host; refusing to render");
    }
    let entry = Entry {
        program: check_program(exe)?,
        args: vec![OsString::from("--render-child")],
        lib: Some(check_lib(lib)?),
        scene: Some(check_scene(scene)?),
    };
    let output = check_output(output)?;
    build(&entry, &output, device)
}

/// Containment probe: same namespaces, mounts, limits, seccomp filter and
/// environment as a real render child, then assert the resulting properties
/// from inside.
fn probe() -> Result<VerifiedLauncher> {
    if !cfg!(any(target_arch = "x86_64", target_arch = "aarch64")) {
        bail!("unsupported architecture: no seccomp arch value");
    }
    let launcher = discover_bwrap()?;
    let host = Host::system();
    let shell = host
        .verify(Path::new("/bin/sh"), Want::Executable)
        .context("no verified root-owned /bin/sh to check the sandbox with")?;
    let plan = RuntimePlan::resolve(
        &host,
        &[Root::new(&shell.path, "/bin/sh")],
        None,
        Device::Cpu,
    )
    .context("resolving the /bin/sh runtime for the containment probe")?;

    let filter_fd = seccomp_fd()?;
    let mut args = base_args(&plan)?;
    // The one self-test uses a shell with builtins only. A rendering
    // namespace gets no shell, interpreter or general /usr/bin mount.
    arg(&mut args, "--ro-bind");
    arg(&mut args, path_str(&shell.path)?);
    arg(&mut args, "/bin/sh");
    for value in ["--dir", "/out", "--chdir", "/out", "--remount-ro", "/"] {
        arg(&mut args, value);
    }
    arg(&mut args, "--clearenv");
    push_env(&mut args, plan.use_syslib);
    arg(&mut args, "--seccomp");
    args.push(OsString::from(SECCOMP_CHILD_FD.to_string()));
    arg(&mut args, "--");
    arg(&mut args, "/bin/sh");
    arg(&mut args, "-c");
    arg(&mut args, PROBE_SCRIPT);

    let mut command = Command::new(&launcher.path);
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
        .with_context(|| format!("running the {} containment probe", launcher.path.display()))?;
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
    Ok(launcher)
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
    let launcher = ready()?;
    let mut roots = vec![Root::new(&entry.program, "/app/bin/ba-daemon")];
    if let Some(lib) = &entry.lib {
        roots.push(Root::new(
            &app_file(lib, Path::new("libbaku.so"))?,
            "/app/lib/libbaku.so",
        ));
    }
    let plan = RuntimePlan::resolve(&Host::system(), &roots, entry.lib.as_deref(), device)
        .context("resolving the render runtime")?;

    let filter_fd = seccomp_fd()?;
    let mut args = base_args(&plan)?;
    // Retain bubblewrap's namespace reaper: if the launcher is killed it
    // tears down the whole process tree. It reports its host PID to the
    // trusted admission helper before the renderer receives its recipe.
    for value in ["--info-fd", "1"] {
        arg(&mut args, value);
    }

    for node in device_binds(device)? {
        let node = path_str(&node)?.to_owned();
        arg(&mut args, "--dev-bind");
        arg(&mut args, &node);
        arg(&mut args, &node);
    }
    if device == Device::Optix {
        // Recent NVIDIA drivers ship the denoiser models outside libnvoptix.
        arg(&mut args, "--ro-bind-try");
        arg(&mut args, NVOPTIX_MODELS);
        arg(&mut args, NVOPTIX_MODELS);
    }
    if matches!(device, Device::Optix | Device::Cuda) {
        for name in NVIDIA_ICDS {
            let icd = format!("{VULKAN_ICDS}/{name}");
            arg(&mut args, "--ro-bind-try");
            arg(&mut args, &icd);
            arg(&mut args, &icd);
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
    let frame = output.join(super::FRAME_FILE);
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
    push_env(&mut args, plan.use_syslib);
    if matches!(device, Device::Optix | Device::Cuda) {
        for value in ["--setenv", "CUDA_VISIBLE_DEVICES", "0"] {
            arg(&mut args, value);
        }
    }
    arg(&mut args, "--seccomp");
    args.push(OsString::from(SECCOMP_CHILD_FD.to_string()));
    arg(&mut args, "--");
    arg(&mut args, "/app/bin/ba-daemon");
    args.extend(entry.args.iter().cloned());

    let mut command = Command::new(&launcher.path);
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
fn base_args(plan: &RuntimePlan) -> Result<Vec<OsString>> {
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
    add_runtime_root(&mut args, plan)?;
    for source in ETC_FILES {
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

/// Read-only system libraries and the loader: the host's usr-merge layout
/// without exposing `/etc` as a whole, then the individual closure files the
/// plan verified for hosts without a complete FHS runtime.
fn add_runtime_root(args: &mut Vec<OsString>, plan: &RuntimePlan) -> Result<()> {
    if plan.fhs_usr {
        for path in USR_TREES {
            arg(args, "--ro-bind-try");
            arg(args, path);
            arg(args, path);
        }
    }
    for (name, suppressed) in [("lib", plan.suppress_lib), ("lib64", plan.suppress_lib64)] {
        if suppressed {
            continue;
        }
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
    for (dest, source) in &plan.file_binds {
        arg(args, "--ro-bind");
        arg(args, path_str(source)?);
        arg(args, path_str(dest)?);
    }
    Ok(())
}

/// The fixed child environment. Everything else is cleared by both the parent
/// and `--clearenv`.
fn push_env(args: &mut Vec<OsString>, use_syslib: bool) {
    for (key, value) in child_env(use_syslib) {
        arg(args, "--setenv");
        arg(args, key);
        args.push(value);
    }
}

fn child_env(use_syslib: bool) -> Vec<(&'static str, OsString)> {
    let value = |text: &str| OsString::from(text);
    let library_path = if use_syslib {
        "/app/lib:/app/lib/lib:/app/syslib"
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
        ("LD_LIBRARY_PATH", value(library_path)),
        // Hide any accelerator a driver might auto-detect on a CPU lane.
        ("CUDA_VISIBLE_DEVICES", OsString::new()),
        ("HIP_VISIBLE_DEVICES", OsString::new()),
        ("ROCR_VISIBLE_DEVICES", OsString::new()),
    ]
}

fn device_binds(device: Device) -> Result<Vec<PathBuf>> {
    if device == Device::Cpu {
        return Ok(Vec::new());
    }
    if !matches!(device, Device::Optix | Device::Cuda) {
        bail!("uncertified accelerator profile");
    }
    let mut paths = Vec::with_capacity(NVIDIA.len());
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
        paths.push(path);
    }
    Ok(paths)
}

/// The installed daemon, resolved to the file that will be bound. Package
/// managers commonly install a link; the target must still be `ba-daemon`.
fn check_program(exe: &Path) -> Result<PathBuf> {
    require_absolute(exe, "render executable")?;
    if exe.file_name() != Some(OsStr::new("ba-daemon")) {
        bail!("render executable must be the installed ba-daemon");
    }
    let canonical = std::fs::canonicalize(exe)
        .with_context(|| format!("render executable {}", exe.display()))?;
    if canonical.file_name() != Some(OsStr::new("ba-daemon")) {
        bail!(
            "render executable must be the installed ba-daemon, not {}",
            canonical.display()
        );
    }
    let meta = std::fs::symlink_metadata(&canonical)
        .with_context(|| format!("render executable {}", canonical.display()))?;
    if !meta.file_type().is_file() {
        bail!("render executable is not a regular file");
    }
    if meta.mode() & 0o111 == 0 {
        bail!("render executable is not executable");
    }
    if meta.len() == 0 {
        bail!("render executable is empty");
    }
    Ok(canonical)
}

fn check_lib(lib: &Path) -> Result<PathBuf> {
    require_absolute(lib, "runtime root")?;
    let canonical =
        std::fs::canonicalize(lib).with_context(|| format!("runtime root {}", lib.display()))?;
    let meta = std::fs::symlink_metadata(&canonical)
        .with_context(|| format!("runtime root {}", canonical.display()))?;
    if !meta.is_dir() {
        bail!("runtime root is not a directory");
    }
    app_file(&canonical, Path::new("libbaku.so")).context("runtime root has no libbaku.so")?;
    if !canonical.join("5.3").is_dir() {
        bail!("runtime root has no 5.3 resources");
    }
    Ok(canonical)
}

/// A regular file inside the canonical runtime root whose links stay inside.
fn app_file(root: &Path, relative: &Path) -> Result<PathBuf> {
    let path = root.join(relative);
    let canonical =
        std::fs::canonicalize(&path).with_context(|| format!("resolving {}", path.display()))?;
    if !canonical.starts_with(root) {
        bail!(
            "{} escapes the runtime root {}",
            path.display(),
            root.display()
        );
    }
    if !std::fs::metadata(&canonical)?.is_file() {
        bail!("{} is not a regular file", canonical.display());
    }
    Ok(canonical)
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

// ---------------------------------------------------------------------------
// Verified root-owned paths.

/// Who must own every directory, link and file on a verified path.
#[derive(Clone, Debug)]
struct Trust {
    uid: u32,
    /// Directory whose ancestors are not inspected: `/` in production, a
    /// private directory in unit tests.
    anchor: PathBuf,
}

impl Trust {
    fn root() -> Self {
        Self {
            uid: 0,
            anchor: PathBuf::from("/"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Want {
    Executable,
    File,
    Dir,
}

/// A verified path: its canonical location and the inode it named.
#[derive(Clone, Debug, PartialEq, Eq)]
struct VerifiedFile {
    path: PathBuf,
    dev: u64,
    ino: u64,
}

/// The bubblewrap launcher the containment probe ran.
type VerifiedLauncher = VerifiedFile;

/// A path resolved one component at a time.
struct Walk {
    path: PathBuf,
    meta: Metadata,
    /// Every symbolic link followed, in order.
    links: Vec<PathBuf>,
}

/// A directory only `uid` can change entries in. Sticky group-writable store
/// roots (`/nix/store` 1775 root:nixbld, `/gnu/store` 1775 root:guixbuild)
/// qualify; world-writable ones such as `/tmp` never do.
fn dir_trusted(meta: &Metadata, uid: u32) -> bool {
    let mode = meta.mode();
    meta.is_dir()
        && meta.uid() == uid
        && (mode & 0o022 == 0 || (mode & 0o002 == 0 && mode & 0o1000 != 0))
}

fn push_components(pending: &mut VecDeque<OsString>, path: &Path) {
    for component in path.components().rev() {
        match component {
            Component::Normal(name) => pending.push_front(name.to_os_string()),
            Component::ParentDir => pending.push_front(OsString::from("..")),
            Component::RootDir | Component::CurDir | Component::Prefix(_) => {}
        }
    }
}

/// Starts (or restarts, for an absolute link target) a walk at the trust
/// anchor when the path is inside it, otherwise at `/`.
fn walk_start(
    target: &Path,
    anchor: &Path,
    trust: Option<&Trust>,
    current: &mut PathBuf,
    pending: &mut VecDeque<OsString>,
) -> Result<Metadata> {
    let (start, rest) = match target.strip_prefix(anchor) {
        Ok(rest) => (anchor, rest),
        Err(_) => (Path::new("/"), target.strip_prefix("/").unwrap_or(target)),
    };
    push_components(pending, rest);
    *current = start.to_path_buf();
    let meta = std::fs::symlink_metadata(start)
        .with_context(|| format!("inspecting {}", start.display()))?;
    if let Some(trust) = trust
        && !dir_trusted(&meta, trust.uid)
    {
        bail!(
            "{} is not a directory owned by uid {} and closed to others",
            start.display(),
            trust.uid
        );
    }
    Ok(meta)
}

/// Resolves `path` component by component without trusting `canonicalize`.
/// With `trust`, every directory passed through and every link followed
/// must belong to `trust.uid` and only it may modify those directories.
fn walk_path(path: &Path, trust: Option<&Trust>) -> Result<Walk> {
    if !path.is_absolute() {
        bail!("path must be absolute: {}", path.display());
    }
    if path.as_os_str().len() > MAX_PATH_BYTES {
        bail!("path is too long: {}", path.display());
    }
    let anchor = trust.map_or(Path::new("/"), |trust| trust.anchor.as_path());
    let mut pending = VecDeque::new();
    let mut current = PathBuf::new();
    let mut meta = walk_start(path, anchor, trust, &mut current, &mut pending)?;
    let mut links = Vec::new();
    let mut hops = 0usize;
    while let Some(name) = pending.pop_front() {
        if name == ".." {
            if current == anchor && anchor != Path::new("/") {
                bail!("{} leaves the trusted tree", path.display());
            }
            current.pop();
            meta = std::fs::symlink_metadata(&current)
                .with_context(|| format!("inspecting {}", current.display()))?;
            continue;
        }
        let next = current.join(&name);
        let next_meta = std::fs::symlink_metadata(&next)
            .with_context(|| format!("inspecting {}", next.display()))?;
        if next_meta.file_type().is_symlink() {
            hops += 1;
            if hops > MAX_SYMLINK_HOPS {
                bail!("too many symbolic links resolving {}", path.display());
            }
            // A link's own mode is always 0777 on Linux; its directory was
            // already verified, so only its owner matters.
            if let Some(trust) = trust
                && next_meta.uid() != trust.uid
            {
                bail!(
                    "symbolic link {} is not owned by uid {}",
                    next.display(),
                    trust.uid
                );
            }
            let target = std::fs::read_link(&next)
                .with_context(|| format!("reading link {}", next.display()))?;
            if target.as_os_str().len() > MAX_PATH_BYTES {
                bail!("link target is too long: {}", next.display());
            }
            links.push(next);
            if target.is_absolute() {
                meta = walk_start(&target, anchor, trust, &mut current, &mut pending)?;
            } else {
                push_components(&mut pending, &target);
            }
            continue;
        }
        if !pending.is_empty() {
            if !next_meta.is_dir() {
                bail!("{} is not a directory", next.display());
            }
            if let Some(trust) = trust
                && !dir_trusted(&next_meta, trust.uid)
            {
                bail!(
                    "directory {} is not owned by uid {} or is writable by others",
                    next.display(),
                    trust.uid
                );
            }
        }
        current = next;
        meta = next_meta;
    }
    Ok(Walk {
        path: current,
        meta,
        links,
    })
}

/// Verifies the whole chain to `path` and the final object, which must belong
/// to `trust.uid` and not be writable by group or other.
fn verify(path: &Path, trust: &Trust, want: Want) -> Result<VerifiedFile> {
    let walk =
        walk_path(path, Some(trust)).with_context(|| format!("verifying {}", path.display()))?;
    let meta = &walk.meta;
    let shown = walk.path.display();
    if meta.uid() != trust.uid {
        bail!("{shown} is not owned by uid {}", trust.uid);
    }
    if meta.mode() & 0o022 != 0 {
        bail!("{shown} is writable by group or other");
    }
    match want {
        Want::Dir if !meta.is_dir() => bail!("{shown} is not a directory"),
        Want::File | Want::Executable if !meta.is_file() => {
            bail!("{shown} is not a regular file")
        }
        Want::Executable if meta.mode() & 0o111 == 0 => bail!("{shown} is not executable"),
        _ => {}
    }
    Ok(VerifiedFile {
        path: walk.path,
        dev: meta.dev(),
        ino: meta.ino(),
    })
}

fn verify_root_owned_executable(path: &Path) -> Result<VerifiedFile> {
    verify(path, &Trust::root(), Want::Executable)
}

fn discover_bwrap() -> Result<VerifiedLauncher> {
    let candidates: Vec<PathBuf> = BWRAP_CANDIDATES.iter().map(PathBuf::from).collect();
    discover_bwrap_in(
        &candidates,
        std::env::var_os("PATH").as_deref(),
        &Trust::root(),
    )
}

/// The first fixed candidate that exists must verify. Only when none exists
/// is `PATH` scanned, and there only verified directories are considered.
fn discover_bwrap_in(
    candidates: &[PathBuf],
    search: Option<&OsStr>,
    trust: &Trust,
) -> Result<VerifiedLauncher> {
    for candidate in candidates {
        match std::fs::symlink_metadata(candidate) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            _ => {
                return verify(candidate, trust, Want::Executable).with_context(|| {
                    format!(
                        "bubblewrap at {} is not a verified root-owned executable",
                        candidate.display()
                    )
                });
            }
        }
    }
    for directory in search.map(std::env::split_paths).into_iter().flatten() {
        if directory.as_os_str().is_empty() || !directory.is_absolute() {
            continue;
        }
        if verify(&directory, trust, Want::Dir).is_err() {
            continue;
        }
        if let Ok(launcher) = verify(&directory.join("bwrap"), trust, Want::Executable) {
            return Ok(launcher);
        }
    }
    bail!("bubblewrap is not installed as a verified root-owned executable")
}

/// Refuses a launcher that changed since the containment probe ran.
fn revalidate(launcher: &VerifiedLauncher) -> Result<()> {
    let now = verify_root_owned_executable(&launcher.path)?;
    if (now.dev, now.ino) != (launcher.dev, launcher.ino) {
        bail!(
            "bubblewrap at {} was replaced after the containment probe",
            launcher.path.display()
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Runtime closure.

/// Host facts the runtime closure is resolved against. Absolute paths in the
/// child's system namespace name `sysroot` on the host (`/` in production).
struct Host {
    trust: Trust,
    sysroot: PathBuf,
    /// Real loaders behind a `nix-ld` interpreter, most specific first.
    nix_ld: Vec<PathBuf>,
    /// Last-resort library directories; hits are bound at `/app/syslib`.
    fallback: Vec<PathBuf>,
}

impl Host {
    fn system() -> Self {
        let list = |name: &str| -> Vec<PathBuf> {
            std::env::var_os(name)
                .map(|value| {
                    std::env::split_paths(&value)
                        .filter(|path| path.is_absolute())
                        .collect()
                })
                .unwrap_or_default()
        };
        let mut nix_ld: Vec<PathBuf> = std::env::var_os("NIX_LD")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
            .into_iter()
            .collect();
        nix_ld.push(PathBuf::from(NIX_LD_LOADER));
        let mut fallback = list("NIX_LD_LIBRARY_PATH");
        fallback.push(PathBuf::from("/run/current-system/sw/share/nix-ld/lib"));
        fallback.extend(list("LD_LIBRARY_PATH"));
        fallback.push(PathBuf::from("/run/current-system/sw/lib"));
        fallback.push(PathBuf::from("/run/current-system/profile/lib"));
        let mut unique = BTreeSet::new();
        fallback.retain(|path| unique.insert(path.clone()));
        Self {
            trust: Trust::root(),
            sysroot: PathBuf::from("/"),
            nix_ld,
            fallback,
        }
    }

    fn host(&self, path: &Path) -> PathBuf {
        self.sysroot.join(path.strip_prefix("/").unwrap_or(path))
    }

    /// The system-namespace path of a host path, if it is inside `sysroot`.
    fn system_path(&self, host: &Path) -> Option<PathBuf> {
        host.strip_prefix(&self.sysroot)
            .ok()
            .map(|rest| Path::new("/").join(rest))
    }

    /// Whether `path` names something, following links like the loader.
    fn present(&self, path: &Path) -> Result<bool> {
        match std::fs::metadata(self.host(path)) {
            Ok(_) => Ok(true),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) =>
            {
                Ok(false)
            }
            Err(error) => Err(error).with_context(|| format!("inspecting {}", path.display())),
        }
    }

    fn exists_nofollow(&self, path: &Path) -> bool {
        std::fs::symlink_metadata(self.host(path)).is_ok()
    }

    fn is_dir(&self, path: &Path) -> bool {
        std::fs::metadata(self.host(path)).is_ok_and(|meta| meta.is_dir())
    }

    fn verify(&self, path: &Path, want: Want) -> Result<VerifiedFile> {
        verify(&self.host(path), &self.trust, want)
    }
}

/// One object mapped by the loader or the runtime, and its child path.
struct Root {
    host: PathBuf,
    child: PathBuf,
}

impl Root {
    fn new(host: &Path, child: &str) -> Self {
        Self {
            host: host.to_path_buf(),
            child: PathBuf::from(child),
        }
    }
}

/// How the runtime outside `/app` is presented to one child, computed before
/// any bubblewrap argument is emitted.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct RuntimePlan {
    /// `/usr` exists, so its library and data trees are bound when present.
    fhs_usr: bool,
    /// The interpreter is bound inside `/lib` or `/lib64`, so the host's own
    /// tree there (for example a `nix-ld` shim) must not be mounted.
    suppress_lib: bool,
    suppress_lib64: bool,
    /// Child destination to verified canonical host file.
    file_binds: BTreeMap<PathBuf, PathBuf>,
    /// Some file is bound under `/app/syslib`.
    use_syslib: bool,
}

impl RuntimePlan {
    /// Resolves the loader closure of `roots` (the first one is the program)
    /// plus the accelerator files of `device`, failing closed when any
    /// dependency has no verified source the child can reach.
    fn resolve(host: &Host, roots: &[Root], app: Option<&Path>, device: Device) -> Result<Self> {
        let mut closure = Closure::new(host, app, roots);
        closure.run(roots, device)?;
        let mut plan = closure.plan;
        plan.use_syslib = plan.file_binds.keys().any(|dest| dest.starts_with(SYSLIB));
        Ok(plan)
    }
}

/// A queued object: where it lives on the host and where the child sees it.
struct Object {
    host: PathBuf,
    /// Child directory the loader expands `$ORIGIN` to.
    origin: PathBuf,
    /// Host directory (in system-namespace coordinates) when this object was
    /// relocated into `/app/syslib`, so its `$ORIGIN` entries still locate
    /// host siblings and bind them into `/app/syslib`.
    host_origin: Option<PathBuf>,
    info: ElfInfo,
    /// `DT_RPATH` of the loading chain, nearest first, with binding placement.
    inherited: Vec<(PathBuf, Place)>,
}

/// A dependency located in one search directory.
struct Found {
    host: PathBuf,
    origin: PathBuf,
    host_origin: Option<PathBuf>,
    info: ElfInfo,
    /// Where it must be bound, if the runtime mounts do not show it already.
    dest: Option<PathBuf>,
}

/// Where a hit in a search directory is bound.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Place {
    /// At the searched path when it is free, else under `/app/syslib`.
    Natural,
    /// At exactly the searched path (explicit `DT_NEEDED` paths).
    Exact,
    /// Always under `/app/syslib`.
    Syslib,
}

struct Closure<'a> {
    host: &'a Host,
    /// Canonical runtime root bound at `/app/lib`.
    app: Option<&'a Path>,
    plan: RuntimePlan,
    /// Child paths of the roots, bound by the caller.
    fixed: Vec<PathBuf>,
    /// Host trees and files mounted at the same child path.
    mounted: Vec<PathBuf>,
    /// The subset of `mounted` an FHS loader searches.
    fhs_roots: Vec<PathBuf>,
    /// The interpreter is the host's FHS loader, which also searches the FHS
    /// default directories and `/etc/ld.so.cache`.
    fhs_loader: bool,
    interp_dir: Option<PathBuf>,
    /// Bare SONAMEs and requested names already loaded by the dynamic loader
    /// in BFS order, reused on subsequent `DT_NEEDED` hits like `ld.so`.
    loaded_names: BTreeSet<String>,
    parsed: BTreeMap<PathBuf, ElfInfo>,
    seen: BTreeSet<(PathBuf, PathBuf)>,
    queue: VecDeque<Object>,
    edges: usize,
}

fn syslib(name: &str) -> PathBuf {
    Path::new(SYSLIB).join(name)
}

fn under_any(path: &Path, roots: &[PathBuf]) -> bool {
    roots.iter().any(|root| path.starts_with(root))
}

fn overlaps(a: &Path, b: &Path) -> bool {
    a.starts_with(b) || b.starts_with(a)
}

/// A normalized absolute child destination outside every reserved tree.
fn check_dest(dest: &Path) -> Result<PathBuf> {
    let text = path_str(dest)?;
    if text.len() > MAX_PATH_BYTES {
        bail!("bind destination is too long: {text}");
    }
    let mut components = dest.components();
    if components.next() != Some(Component::RootDir) {
        bail!("bind destination must be absolute: {text}");
    }
    let mut normal = PathBuf::from("/");
    for component in components {
        match component {
            Component::Normal(name) => normal.push(name),
            _ => bail!("bind destination must be a plain absolute path: {text}"),
        }
    }
    let depth = normal.components().count() - 1;
    if depth == 0 {
        bail!("bind destination must not be the root");
    }
    if let Some(reserved) = RESERVED
        .iter()
        .find(|reserved| normal.starts_with(reserved))
    {
        bail!("bind destination {text} is inside reserved {reserved}");
    }
    if normal.starts_with("/app") && !(normal.starts_with(SYSLIB) && depth == 3) {
        bail!("only {SYSLIB}/<name> may be bound under /app, not {text}");
    }
    Ok(normal)
}

/// Expands `$ORIGIN`/`${ORIGIN}` entries, pairing each directory with its
/// binding placement. When an object was relocated into `/app/syslib`, entries
/// using `$ORIGIN` expand against its original host directory and bind hits
/// into `/app/syslib` so the child loader reaches them via `LD_LIBRARY_PATH`.
fn expand_placed(
    entries: &[String],
    origin: &Path,
    host_origin: Option<&Path>,
) -> Vec<(PathBuf, Place)> {
    let mut dirs = Vec::new();
    for entry in entries {
        if entry.is_empty() {
            continue;
        }
        let uses_origin = entry.contains("$ORIGIN") || entry.contains("${ORIGIN}");
        let (base, place) = match (uses_origin, host_origin) {
            (true, Some(host_origin)) => (host_origin, Place::Syslib),
            _ => (origin, Place::Natural),
        };
        let Some(base) = base.to_str() else {
            continue;
        };
        let Some(text) = expand_origin(entry, base) else {
            continue;
        };
        let path = Path::new(&text);
        if !path.is_absolute() || text.len() > MAX_PATH_BYTES {
            continue;
        }
        let mut normal = PathBuf::from("/");
        for component in path.components() {
            match component {
                Component::Normal(name) => normal.push(name),
                // Relocated host-side searches may traverse directory symlinks,
                // so retain `..` and let `walk_path` resolve symlinks before `..`.
                Component::ParentDir if place == Place::Syslib => normal.push(".."),
                Component::ParentDir => {
                    normal.pop();
                }
                _ => {}
            }
        }
        let item = (normal, place);
        if !dirs.contains(&item) {
            dirs.push(item);
        }
    }
    dirs
}

/// Expands `$ORIGIN`/`${ORIGIN}` in loader search entries against the child
/// directory of the object. Empty, relative and unsupported entries (`$LIB`,
/// `$PLATFORM`) name nothing the child can reach and are dropped.
#[cfg(test)]
fn expand(entries: &[String], origin: &Path) -> Vec<PathBuf> {
    expand_placed(entries, origin, None)
        .into_iter()
        .map(|(dir, _)| dir)
        .collect()
}

fn expand_origin(entry: &str, origin: &str) -> Option<String> {
    let mut out = String::with_capacity(entry.len() + origin.len());
    let mut rest = entry;
    while let Some(at) = rest.find('$') {
        out.push_str(&rest[..at]);
        let token = &rest[at + 1..];
        if let Some(after) = token.strip_prefix("{ORIGIN}") {
            out.push_str(origin);
            rest = after;
        } else if let Some(after) = token.strip_prefix("ORIGIN")
            && !after.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
        {
            out.push_str(origin);
            rest = after;
        } else {
            return None;
        }
    }
    out.push_str(rest);
    Some(out)
}

fn check_soname(name: &str) -> Result<()> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\0')
        || name.len() > 255
    {
        bail!("invalid DT_NEEDED name {name:?}");
    }
    Ok(())
}

impl<'a> Closure<'a> {
    fn new(host: &'a Host, app: Option<&'a Path>, roots: &[Root]) -> Self {
        let mut closure = Self {
            host,
            app,
            plan: RuntimePlan {
                fhs_usr: host.is_dir(Path::new("/usr")),
                ..RuntimePlan::default()
            },
            fixed: roots.iter().map(|root| root.child.clone()).collect(),
            mounted: Vec::new(),
            fhs_roots: Vec::new(),
            fhs_loader: false,
            interp_dir: None,
            loaded_names: BTreeSet::new(),
            parsed: BTreeMap::new(),
            seen: BTreeSet::new(),
            queue: VecDeque::new(),
            edges: 0,
        };
        closure.refresh_mounts();
        closure
    }

    /// Mirrors what `add_runtime_root` and `base_args` will mount.
    fn refresh_mounts(&mut self) {
        let mut mounted = Vec::new();
        if self.plan.fhs_usr {
            mounted.extend(
                USR_TREES
                    .iter()
                    .map(PathBuf::from)
                    .filter(|path| self.host.is_dir(path)),
            );
        }
        for (name, suppressed) in [
            ("/lib", self.plan.suppress_lib),
            ("/lib64", self.plan.suppress_lib64),
        ] {
            if !suppressed && self.host.exists_nofollow(Path::new(name)) {
                mounted.push(PathBuf::from(name));
            }
        }
        self.fhs_roots = mounted
            .iter()
            .filter(|path| {
                FHS_LIB_ROOTS
                    .iter()
                    .any(|root| path.as_path() == Path::new(root))
            })
            .cloned()
            .collect();
        mounted.extend(
            ETC_FILES
                .iter()
                .map(PathBuf::from)
                .filter(|path| self.host.exists_nofollow(path)),
        );
        self.mounted = mounted;
    }

    fn run(&mut self, roots: &[Root], device: Device) -> Result<()> {
        let (main, rest) = roots.split_first().context("no runtime roots")?;
        let info = self.parse(&main.host)?;
        if let Some(interp) = &info.interp {
            self.interp(interp)?;
        }
        let origin = |root: &Root| root.child.parent().unwrap_or(Path::new("/")).to_path_buf();
        let chain = if info.runpath.is_empty() {
            expand_placed(&info.rpath, &origin(main), None)
        } else {
            Vec::new()
        };
        self.enqueue(main.host.clone(), origin(main), None, info, Vec::new())?;
        for root in rest {
            let info = self.parse(&root.host)?;
            self.record_loaded(
                root.child.file_name().and_then(OsStr::to_str),
                info.soname.as_deref(),
            );
            self.enqueue(root.host.clone(), origin(root), None, info, chain.clone())?;
        }
        self.nvidia(device, &chain)?;
        self.walk()
    }

    fn parse(&mut self, path: &Path) -> Result<ElfInfo> {
        match self.parse_search(path)? {
            Some(info) => Ok(info),
            None => bail!("{} is not a native ELF64 object", path.display()),
        }
    }

    /// Like [`Self::parse`], but an object for another class or machine is
    /// `None`: the loader skips those while searching.
    fn parse_search(&mut self, path: &Path) -> Result<Option<ElfInfo>> {
        if let Some(info) = self.parsed.get(path) {
            return Ok(Some(info.clone()));
        }
        match parse_elf64(path) {
            Ok(info) => {
                self.parsed.insert(path.to_path_buf(), info.clone());
                Ok(Some(info))
            }
            Err(ElfError::Incompatible(_)) => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    /// Classifies `PT_INTERP`: the host FHS loader stays as mounted; a
    /// `nix-ld` shim is replaced by its verified real loader; any other
    /// interpreter is bound as one verified file at its own path.
    fn interp(&mut self, interp: &Path) -> Result<()> {
        let interp = check_dest(interp)
            .with_context(|| format!("unsupported program interpreter {}", interp.display()))?;
        let canonical = std::fs::canonicalize(self.host.host(&interp))
            .with_context(|| format!("program interpreter {} is missing", interp.display()))?;
        let real = if canonical.file_name() == Some(OsStr::new("nix-ld")) {
            let real = self.nix_ld_loader()?;
            self.bind_interp(&interp, &real.path)?;
            real.path
        } else if let Some(file) = self.covered(&interp)? {
            self.fhs_loader = true;
            file
        } else {
            let real = self
                .host
                .verify(&interp, Want::Executable)
                .context("program interpreter is not a verified root-owned executable")?;
            self.bind_interp(&interp, &real.path)?;
            real.path
        };
        let info = self.parse(&real)?;
        let directory = real
            .parent()
            .and_then(|parent| self.host.system_path(parent))
            .context("program interpreter has no directory")?;
        self.interp_dir = Some(directory);
        self.record_loaded(None, info.soname.as_deref());
        for path in [interp.as_path(), real.as_path()] {
            self.record_loaded(path.file_name().and_then(OsStr::to_str), None);
        }
        Ok(())
    }

    fn nix_ld_loader(&self) -> Result<VerifiedFile> {
        for candidate in &self.host.nix_ld {
            if !self.host.present(candidate)? {
                continue;
            }
            return self
                .host
                .verify(candidate, Want::Executable)
                .with_context(|| {
                    format!(
                        "nix-ld loader {} is not a verified root-owned executable",
                        candidate.display()
                    )
                });
        }
        bail!(
            "the program interpreter is nix-ld, but no real loader was found (NIX_LD or {NIX_LD_LOADER})"
        )
    }

    fn bind_interp(&mut self, interp: &Path, real: &Path) -> Result<()> {
        if interp.starts_with("/lib64") {
            self.plan.suppress_lib64 = true;
        } else if interp.starts_with("/lib") {
            self.plan.suppress_lib = true;
        }
        self.refresh_mounts();
        self.insert_bind(interp, real)?;
        Ok(())
    }

    /// The canonical host file when `path` is already visible through the
    /// FHS runtime mounts: the path and every link it follows stay inside.
    fn covered(&self, path: &Path) -> Result<Option<PathBuf>> {
        if !under_any(path, &self.fhs_roots) || !self.host.present(path)? {
            return Ok(None);
        }
        let walk = walk_path(&self.host.host(path), None)?;
        let visible = |host: &Path| {
            self.host
                .system_path(host)
                .is_some_and(|path| under_any(&path, &self.fhs_roots))
        };
        if !walk.meta.is_file()
            || !visible(&walk.path)
            || !walk.links.iter().all(|link| visible(link))
        {
            return Ok(None);
        }
        Ok(Some(walk.path))
    }

    /// Mounts that would hide or be hidden by a file bound at `dest`.
    fn blocked(&self, dest: &Path) -> bool {
        self.mounted
            .iter()
            .chain(&self.fixed)
            .any(|tree| overlaps(dest, tree))
    }

    /// Records one verified file bind. The same file twice is a no-op; a
    /// different file, an overlapping destination or a reserved one fails.
    fn insert_bind(&mut self, dest: &Path, source: &Path) -> Result<bool> {
        let dest = check_dest(dest)?;
        if self.blocked(&dest) {
            bail!(
                "bind destination {} overlaps a runtime mount",
                dest.display()
            );
        }
        match self.plan.file_binds.get(&dest) {
            Some(existing) if existing == source => return Ok(false),
            Some(existing) => bail!(
                "conflicting runtime files for {}: {} and {}",
                dest.display(),
                existing.display(),
                source.display()
            ),
            None => {}
        }
        if let Some(other) = self
            .plan
            .file_binds
            .keys()
            .find(|other| overlaps(&dest, other))
        {
            bail!(
                "bind destination {} overlaps {}",
                dest.display(),
                other.display()
            );
        }
        if self.plan.file_binds.len() >= MAX_BINDS {
            bail!("runtime closure needs more than {MAX_BINDS} file binds");
        }
        self.plan.file_binds.insert(dest, source.to_path_buf());
        Ok(true)
    }

    fn place(&self, natural: &Path, name: &str) -> PathBuf {
        let free = check_dest(natural).is_ok_and(|dest| {
            !self.blocked(&dest)
                && self
                    .plan
                    .file_binds
                    .keys()
                    .all(|other| other == &dest || !overlaps(&dest, other))
        });
        if free {
            natural.to_path_buf()
        } else {
            syslib(name)
        }
    }

    fn record_loaded(&mut self, requested: Option<&str>, soname: Option<&str>) {
        for name in [requested, soname].into_iter().flatten() {
            if !name.is_empty() && !name.contains('/') {
                self.loaded_names.insert(name.to_owned());
            }
        }
    }

    fn enqueue(
        &mut self,
        host: PathBuf,
        origin: PathBuf,
        host_origin: Option<PathBuf>,
        info: ElfInfo,
        inherited: Vec<(PathBuf, Place)>,
    ) -> Result<()> {
        if !self.seen.insert((host.clone(), origin.clone())) {
            return Ok(());
        }
        if self.seen.len() > MAX_OBJECTS {
            bail!("runtime closure has more than {MAX_OBJECTS} objects");
        }
        self.queue.push_back(Object {
            host,
            origin,
            host_origin,
            info,
            inherited,
        });
        Ok(())
    }

    fn accept(
        &mut self,
        found: Found,
        requested: Option<&str>,
        inherited: &[(PathBuf, Place)],
    ) -> Result<()> {
        if let Some(dest) = &found.dest {
            self.insert_bind(dest, &found.host)?;
        }
        self.record_loaded(requested, found.info.soname.as_deref());
        self.enqueue(
            found.host,
            found.origin,
            found.host_origin,
            found.info,
            inherited.to_vec(),
        )
    }

    fn walk(&mut self) -> Result<()> {
        while let Some(object) = self.queue.pop_front() {
            let runpath = expand_placed(
                &object.info.runpath,
                &object.origin,
                object.host_origin.as_deref(),
            );
            // DT_RUNPATH disables DT_RPATH for this object and its loaders.
            let mut chain = if object.info.runpath.is_empty() {
                expand_placed(
                    &object.info.rpath,
                    &object.origin,
                    object.host_origin.as_deref(),
                )
            } else {
                Vec::new()
            };
            chain.extend(object.inherited.iter().cloned());
            for needed in &object.info.needed {
                self.edges += 1;
                if self.edges > MAX_EDGES {
                    bail!("runtime closure has more than {MAX_EDGES} dependencies");
                }
                self.resolve_needed(&object, needed, &chain, &runpath)
                    .with_context(|| format!("{needed} needed by {}", object.host.display()))?;
            }
        }
        Ok(())
    }

    /// Searches like `ld.so(8)`: already-loaded names are reused, then the
    /// loading chain's `DT_RPATH` (only without `DT_RUNPATH`),
    /// `LD_LIBRARY_PATH`, the object's `DT_RUNPATH`, the interpreter's own
    /// directory and, for an FHS loader, the default directories. Verified
    /// fallback directories come last.
    fn resolve_needed(
        &mut self,
        object: &Object,
        needed: &str,
        chain: &[(PathBuf, Place)],
        runpath: &[(PathBuf, Place)],
    ) -> Result<()> {
        if self.loaded_names.contains(needed) {
            return Ok(());
        }
        if needed.contains('/') {
            let path = Path::new(needed);
            let dest = check_dest(path).context("unsupported DT_NEEDED path")?;
            let (Some(dir), Some(name)) = (dest.parent(), dest.file_name().and_then(OsStr::to_str))
            else {
                bail!("unsupported DT_NEEDED path");
            };
            let (dir, name) = (dir.to_path_buf(), name.to_owned());
            return match self.find_in(&dir, &name, Place::Exact)? {
                Some(found) => self.accept(found, None, chain),
                None => bail!("{needed} is not available from a verified location"),
            };
        }
        check_soname(needed)?;
        let mut dirs: Vec<(PathBuf, Place)> = Vec::new();
        if object.info.runpath.is_empty() {
            dirs.extend(chain.iter().cloned());
        }
        for dir in ["/app/lib", "/app/lib/lib", SYSLIB] {
            dirs.push((PathBuf::from(dir), Place::Natural));
        }
        dirs.extend(runpath.iter().cloned());
        if let Some(dir) = &self.interp_dir {
            // A non-FHS loader may be relocated away from its compiled-in
            // default search dirs, so bind hits found only via `interp_dir`
            // under `/app/syslib` where `LD_LIBRARY_PATH` always finds them.
            let place = if self.fhs_loader {
                Place::Natural
            } else {
                Place::Syslib
            };
            dirs.push((dir.clone(), place));
        }
        if self.fhs_loader {
            for dir in [
                format!("/lib/{MULTIARCH}"),
                format!("/usr/lib/{MULTIARCH}"),
                "/lib64".into(),
                "/usr/lib64".into(),
                "/lib".into(),
                "/usr/lib".into(),
            ] {
                dirs.push((PathBuf::from(dir), Place::Natural));
            }
        }
        dirs.extend(
            self.host
                .fallback
                .iter()
                .map(|dir| (dir.clone(), Place::Syslib)),
        );
        for (dir, place) in dirs {
            if let Some(found) = self.find_in(&dir, needed, place)? {
                return self.accept(found, Some(needed), chain);
            }
        }
        // An FHS loader still consults the host's ld.so.cache, which may
        // list vendor directories under the mounted trees.
        if self.fhs_loader
            && self.host.present(Path::new("/etc/ld.so.cache"))?
            && (self.host.is_dir(Path::new("/usr/lib"))
                || self.host.is_dir(Path::new("/usr/lib64")))
        {
            return Ok(());
        }
        bail!("not found in any verified library directory")
    }

    /// Looks `name` up in one child-visible directory.
    fn find_in(&mut self, dir: &Path, name: &str, place: Place) -> Result<Option<Found>> {
        let child = dir.join(name);
        if let Some(source) = self.plan.file_binds.get(&child) {
            // Already bound (and queued) under this exact child path.
            let host = source.clone();
            let Some(info) = self.parse_search(&host)? else {
                return Ok(None);
            };
            let host_origin = if dir == Path::new(SYSLIB) {
                host.parent()
                    .and_then(|parent| self.host.system_path(parent))
            } else {
                None
            };
            return Ok(Some(Found {
                host,
                origin: dir.to_path_buf(),
                host_origin,
                info,
                dest: None,
            }));
        }
        if dir.starts_with("/app") {
            let (Some(app), Ok(rest)) = (self.app, dir.strip_prefix("/app/lib")) else {
                return Ok(None);
            };
            let path = app.join(rest).join(name);
            match std::fs::metadata(&path) {
                Ok(_) => {}
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                    ) =>
                {
                    return Ok(None);
                }
                Err(error) => {
                    return Err(error).with_context(|| format!("inspecting {}", path.display()));
                }
            }
            let host = app_file(app, &rest.join(name))?;
            let Some(info) = self.parse_search(&host)? else {
                return Ok(None);
            };
            return Ok(Some(Found {
                host,
                origin: dir.to_path_buf(),
                host_origin: None,
                info,
                dest: None,
            }));
        }
        if under_any(dir, &SANDBOX_ONLY.map(PathBuf::from)) || !self.host.present(&child)? {
            return Ok(None);
        }
        if place != Place::Syslib
            && let Some(host) = self.covered(&child)?
        {
            let Some(info) = self.parse_search(&host)? else {
                return Ok(None);
            };
            return Ok(Some(Found {
                host,
                origin: dir.to_path_buf(),
                host_origin: None,
                info,
                dest: None,
            }));
        }
        let verified = self.host.verify(&child, Want::File)?;
        let Some(info) = self.parse_search(&verified.path)? else {
            return Ok(None);
        };
        let dest = match place {
            Place::Natural => self.place(&child, name),
            Place::Exact => child,
            Place::Syslib => syslib(name),
        };
        let origin = dest.parent().unwrap_or(Path::new("/")).to_path_buf();
        // glibc `RTLD_DI_ORIGIN` preserves the searched directory through
        // symlinks (such as a profile link into `/nix/store`), while the bind
        // source remains the verified canonical file.
        let host_origin = (origin == Path::new(SYSLIB)).then(|| dir.to_path_buf());
        Ok(Some(Found {
            host: verified.path,
            origin,
            host_origin,
            info,
            dest: Some(dest),
        }))
    }

    /// NVIDIA user-space driver files from a NixOS-style driver tree, one
    /// verified file at a time. FHS hosts keep their `--ro-bind-try` paths.
    fn nvidia(&mut self, device: Device, chain: &[(PathBuf, Place)]) -> Result<()> {
        if !matches!(device, Device::Optix | Device::Cuda) {
            return Ok(());
        }
        let driver = Path::new(OPENGL_DRIVER);
        if !self.host.present(driver)? {
            return Ok(());
        }
        self.host
            .verify(driver, Want::Dir)
            .context("NVIDIA driver tree is not verified root-owned")?;
        for name in NVIDIA_ICDS {
            let dest = Path::new(VULKAN_ICDS).join(name);
            let source = driver.join("share/vulkan/icd.d").join(name);
            if self.host.present(&dest)? || !self.host.present(&source)? {
                continue;
            }
            let manifest = self.host.verify(&source, Want::File)?;
            self.insert_bind(&dest, &manifest.path)?;
            let Some(library) = icd_library(&manifest.path)? else {
                continue;
            };
            if !self.host.present(&library)? {
                continue;
            }
            let verified = self.host.verify(&library, Want::File)?;
            let info = self.parse(&verified.path)?;
            let file = library
                .file_name()
                .and_then(OsStr::to_str)
                .context("ICD library has no file name")?;
            let dest = self.place(&library, file);
            let origin = dest.parent().unwrap_or(Path::new("/")).to_path_buf();
            let host_origin = (origin == Path::new(SYSLIB))
                .then(|| library.parent().map(Path::to_path_buf))
                .flatten();
            self.accept(
                Found {
                    host: verified.path,
                    origin,
                    host_origin,
                    info,
                    dest: Some(dest),
                },
                Some(file),
                chain,
            )?;
        }
        let mut optix_dir = None;
        for name in NVIDIA_LIBS {
            let source = driver.join("lib").join(name);
            if !self.host.present(&source)? {
                continue;
            }
            let verified = self.host.verify(&source, Want::File)?;
            let info = self.parse(&verified.path)?;
            if name == "libnvoptix.so.1" {
                optix_dir = verified.path.parent().map(Path::to_path_buf);
            }
            let host_origin = Some(driver.join("lib"));
            self.accept(
                Found {
                    host: verified.path,
                    origin: PathBuf::from(SYSLIB),
                    host_origin,
                    info,
                    dest: Some(syslib(name)),
                },
                Some(name),
                chain,
            )?;
        }
        if device != Device::Optix {
            return Ok(());
        }
        let models = Path::new(NVOPTIX_MODELS);
        let shared = driver.join("share/nvidia/nvoptix.bin");
        if !self.host.present(models)? && self.host.present(&shared)? {
            let verified = self.host.verify(&shared, Want::File)?;
            self.insert_bind(models, &verified.path)?;
        }
        if let Some(dir) = optix_dir {
            let beside = dir.join("nvoptix.bin");
            if std::fs::symlink_metadata(&beside).is_ok() {
                let verified = verify(&beside, &self.host.trust, Want::File)?;
                if !self.host.present(models)? && !self.plan.file_binds.contains_key(models) {
                    self.insert_bind(models, &verified.path)?;
                }
                self.insert_bind(&syslib("nvoptix.bin"), &verified.path)?;
            }
        }
        Ok(())
    }
}

/// The absolute `ICD.library_path` of a Vulkan driver manifest, if any.
fn icd_library(manifest: &Path) -> Result<Option<PathBuf>> {
    let mut text = String::new();
    File::open(manifest)
        .with_context(|| format!("opening {}", manifest.display()))?
        .take(MAX_ICD_BYTES + 1)
        .read_to_string(&mut text)
        .with_context(|| format!("reading {}", manifest.display()))?;
    if text.len() as u64 > MAX_ICD_BYTES {
        bail!("{} is too large", manifest.display());
    }
    let value: serde_json::Value =
        serde_json::from_str(&text).with_context(|| format!("parsing {}", manifest.display()))?;
    let path = value
        .get("ICD")
        .and_then(|icd| icd.get("library_path"))
        .and_then(serde_json::Value::as_str)
        .map(PathBuf::from);
    Ok(path.filter(|path| path.is_absolute()))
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
    use super::super::elf::testing::Synth;
    use super::*;
    use std::net::TcpStream;
    use std::os::unix::fs::PermissionsExt;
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
        std::fs::write(&exe, minimal_elf64()).expect("exe");
        std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).expect("mode");
        let lib = dir.path().join("lib");
        std::fs::create_dir(&lib).expect("lib");
        std::fs::write(lib.join("libbaku.so"), minimal_elf64()).expect("libbaku");
        std::fs::create_dir(lib.join("5.3")).expect("resources");
        Fixture {
            dir,
            scene,
            out,
            exe,
            lib,
        }
    }

    /// A static native ELF64 executable with no loader requirements.
    fn minimal_elf64() -> Vec<u8> {
        Synth::native().bytes()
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
        for device in [Device::Hip, Device::Oneapi, Device::Metal] {
            assert!(!available(device), "{:?} must not be advertised", device);
        }
        let _ = available(Device::Cpu);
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
        let exe = std::fs::canonicalize(&f.exe).unwrap();
        let lib = std::fs::canonicalize(&f.lib).unwrap();
        let pairs = [
            (exe.to_str().unwrap(), "/app/bin/ba-daemon"),
            (lib.to_str().unwrap(), "/app/lib"),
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
        for forbidden in ["--share-net", "--dev-bind", "/home", "/sys", "/run"] {
            assert!(
                !args.iter().any(|arg| arg == forbidden),
                "{forbidden} must not appear in {args:?}"
            );
        }
        // A static program adds nothing beyond the FHS runtime mounts.
        let library_path = args
            .windows(3)
            .find(|window| window[0] == "--setenv" && window[1] == "LD_LIBRARY_PATH")
            .map(|window| window[2].clone());
        assert_eq!(library_path.as_deref(), Some("/app/lib:/app/lib/lib"));
        assert!(!args.iter().any(|arg| arg.starts_with(SYSLIB)));
        for store in ["/nix/store", "/gnu/store", "/bin/sh"] {
            assert!(
                !args.iter().any(|arg| arg == store),
                "{store} must not be bound: {args:?}"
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
        } else if plan.starts_with("sleep") {
            std::thread::sleep(Duration::from_secs(30));
        } else {
            escapes_sentinel(&plan);
        }
    }

    /// Forks a grandchild from the bound program itself: the namespace has no
    /// shell or system tools to borrow.
    fn tree_sentinel() {
        let mut child = std::process::Command::new("/app/bin/ba-daemon")
            .arg0("baku-farm-tree-sentinel")
            .args(["--ignored", "escape_sentinel", "--test-threads=1"])
            .stdin(Stdio::piped())
            .spawn()
            .expect("tree child");
        let mut stdin = child.stdin.take().expect("tree stdin");
        stdin.write_all(b"sleep\n").expect("tree plan");
        drop(stdin);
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
        check!("no_shell", !Path::new("/bin/sh").exists());
        check!(
            "no_store_root_exposure",
            store_minimal("/nix/store") && store_minimal("/gnu/store")
        );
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

    /// A store visible in the namespace is read-only and holds only the
    /// individually bound loader closure: shared objects, no programs.
    fn store_minimal(root: &str) -> bool {
        let root = Path::new(root);
        if !root.exists() {
            return true;
        }
        if std::fs::write(root.join("escape"), b"x").is_ok() {
            return false;
        }
        let mut pending = vec![root.to_path_buf()];
        let mut visited = 0usize;
        while let Some(dir) = pending.pop() {
            let Ok(entries) = std::fs::read_dir(&dir) else {
                return false;
            };
            for entry in entries.flatten() {
                visited += 1;
                if visited > 4096 {
                    return false;
                }
                let name = entry.file_name().to_string_lossy().into_owned();
                let Ok(kind) = entry.file_type() else {
                    return false;
                };
                if kind.is_dir() {
                    if matches!(name.as_str(), "bin" | "sbin" | "libexec") {
                        return false;
                    }
                    pending.push(entry.path());
                } else if !name.contains(".so") {
                    return false;
                }
            }
        }
        true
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
            "no_shell:ok",
            "no_store_root_exposure:ok",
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

    // -----------------------------------------------------------------------
    // Verified paths, launcher discovery and runtime closure. These run on
    // every host: they need no bubblewrap and no root.

    fn uid() -> u32 {
        // SAFETY: getuid has no failure mode.
        unsafe { libc::getuid() }
    }

    /// A private tree whose directories and files have exact modes.
    struct Tree {
        _dir: tempfile::TempDir,
        root: PathBuf,
    }

    impl Tree {
        fn new() -> Self {
            let dir = tempfile::tempdir().expect("tempdir");
            let root = std::fs::canonicalize(dir.path()).expect("canonical tempdir");
            std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755)).unwrap();
            Self { _dir: dir, root }
        }

        fn path(&self, relative: &str) -> PathBuf {
            self.root.join(relative.trim_start_matches('/'))
        }

        /// Creates every missing directory down to `relative` with mode 0755.
        fn dir(&self, relative: &str) -> PathBuf {
            let mut path = self.root.clone();
            for part in Path::new(relative.trim_start_matches('/')).components() {
                path.push(part);
                if !path.exists() {
                    std::fs::create_dir(&path).unwrap();
                    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
                        .unwrap();
                }
            }
            path
        }

        fn chmod(&self, relative: &str, mode: u32) {
            std::fs::set_permissions(self.path(relative), std::fs::Permissions::from_mode(mode))
                .unwrap();
        }

        fn file(&self, relative: &str, bytes: &[u8], mode: u32) -> PathBuf {
            let path = self.path(relative);
            self.dir(
                path.parent()
                    .unwrap()
                    .strip_prefix(&self.root)
                    .unwrap()
                    .to_str()
                    .unwrap(),
            );
            std::fs::write(&path, bytes).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            path
        }

        fn elf(&self, relative: &str, synth: Synth) -> PathBuf {
            self.file(relative, &synth.bytes(), 0o755)
        }

        fn link(&self, relative: &str, target: impl AsRef<Path>) -> PathBuf {
            let path = self.path(relative);
            self.dir(
                path.parent()
                    .unwrap()
                    .strip_prefix(&self.root)
                    .unwrap()
                    .to_str()
                    .unwrap(),
            );
            std::os::unix::fs::symlink(target, &path).unwrap();
            path
        }

        fn trust(&self) -> Trust {
            Trust {
                uid: uid(),
                anchor: self.root.clone(),
            }
        }

        /// A host whose system namespace is `<tree>/root`.
        fn host(&self) -> Host {
            self.dir("root");
            Host {
                trust: self.trust(),
                sysroot: self.path("root"),
                nix_ld: vec![PathBuf::from(NIX_LD_LOADER)],
                fallback: vec![PathBuf::from("/run/current-system/sw/share/nix-ld/lib")],
            }
        }
    }

    fn binds(pairs: &[(&str, &Path)]) -> BTreeMap<PathBuf, PathBuf> {
        pairs
            .iter()
            .map(|(dest, source)| (PathBuf::from(dest), source.to_path_buf()))
            .collect()
    }

    #[test]
    fn verification_follows_the_chain_and_owner() {
        let t = Tree::new();
        let trust = t.trust();
        let tool = t.file("bin/tool", b"x", 0o755);
        assert_eq!(verify(&tool, &trust, Want::Executable).unwrap().path, tool);

        // Intermediate directories.
        for (dir, mode, ok) in [
            ("world", 0o777, false),
            ("tmp-like", 0o1777, false),
            ("group", 0o775, false),
            ("store", 0o1775, true),
            ("plain", 0o555, true),
        ] {
            let path = t.file(&format!("{dir}/tool"), b"x", 0o755);
            t.chmod(dir, mode);
            assert_eq!(
                verify(&path, &trust, Want::Executable).is_ok(),
                ok,
                "{dir} {mode:o}"
            );
        }
        // Even a valid link inside an untrusted directory is refused.
        t.link("world/link", &tool);
        assert!(verify(&t.path("world/link"), &trust, Want::Executable).is_err());

        // Targets.
        for (name, mode) in [("gw", 0o775), ("ow", 0o757)] {
            let path = t.file(&format!("bin/{name}"), b"x", mode);
            assert!(verify(&path, &trust, Want::File).is_err(), "{name}");
        }
        let library = t.file("bin/libgcc_s.so.1", b"x", 0o444);
        assert!(verify(&library, &trust, Want::File).is_ok());
        assert!(verify(&library, &trust, Want::Executable).is_err());
        assert!(verify(&t.path("bin"), &trust, Want::File).is_err());
        assert!(verify(&tool, &trust, Want::Dir).is_err());
        assert!(verify(&t.path("bin"), &trust, Want::Dir).is_ok());

        // Links: relative, absolute, dangling, loops and hop limit.
        t.link("rel", "bin");
        assert_eq!(
            verify(&t.path("rel/tool"), &trust, Want::Executable)
                .unwrap()
                .path,
            tool
        );
        t.link("abs", &tool);
        assert_eq!(
            verify(&t.path("abs"), &trust, Want::File).unwrap().path,
            tool
        );
        t.link("dangling", t.path("bin/none"));
        assert!(verify(&t.path("dangling"), &trust, Want::File).is_err());
        t.link("loop-a", "loop-b");
        t.link("loop-b", "loop-a");
        assert!(verify(&t.path("loop-a"), &trust, Want::File).is_err());
        let mut target = tool.clone();
        for hop in 0..=MAX_SYMLINK_HOPS {
            target = t.link(&format!("hops/{hop}"), &target);
        }
        assert!(verify(&target, &trust, Want::File).is_err(), "41 hops");
        assert!(
            verify(&t.path("hops/39"), &trust, Want::File).is_ok(),
            "40 hops"
        );

        // Ownership.
        let stranger = Trust {
            uid: uid().wrapping_add(1),
            anchor: t.root.clone(),
        };
        assert!(verify(&tool, &stranger, Want::Executable).is_err());
        if uid() != 0 {
            assert!(verify_root_owned_executable(&tool).is_err());
            assert!(verify(&library, &Trust::root(), Want::File).is_err());
        }
    }

    #[test]
    fn bwrap_discovery_fails_closed_on_an_invalid_candidate() {
        let t = Tree::new();
        let trust = t.trust();
        let bad = t.file("bad/bwrap", b"x", 0o775);
        let good = t.file("good/bwrap", b"x", 0o755);
        let on_path = t.file("path/bwrap", b"x", 0o755);
        let search = OsString::from(t.path("path"));
        let error = discover_bwrap_in(
            &[t.path("missing/bwrap"), bad.clone(), good.clone()],
            Some(&search),
            &trust,
        )
        .unwrap_err();
        assert!(
            format!("{error:#}").contains(bad.to_str().unwrap()),
            "{error:#}"
        );

        // A dangling fixed candidate exists and therefore also refuses.
        let dangling = t.link("dangling/bwrap", t.path("nowhere"));
        assert!(discover_bwrap_in(&[dangling, good.clone()], Some(&search), &trust).is_err());

        let found = discover_bwrap_in(
            &[t.path("missing/bwrap"), good.clone()],
            Some(&search),
            &trust,
        )
        .unwrap();
        assert_eq!(found.path, good);
        let found = discover_bwrap_in(&[t.path("missing/bwrap")], Some(&search), &trust).unwrap();
        assert_eq!(found.path, on_path);
        assert!(discover_bwrap_in(&[t.path("missing/bwrap")], None, &trust).is_err());
    }

    #[test]
    fn bwrap_discovery_skips_untrusted_path_entries() {
        let t = Tree::new();
        let trust = t.trust();
        t.file("world/bwrap", b"x", 0o755);
        t.chmod("world", 0o777);
        t.file("writable/bwrap", b"x", 0o775);
        let good = t.file("good/bwrap", b"x", 0o755);
        let search = std::env::join_paths([
            PathBuf::new(),
            PathBuf::from("relative/dir"),
            t.path("world"),
            t.path("absent"),
            t.path("writable"),
            t.path("good"),
        ])
        .unwrap();
        let found = discover_bwrap_in(&[t.path("none/bwrap")], Some(&search), &trust).unwrap();
        assert_eq!(found.path, good);
        let only_bad = std::env::join_paths([t.path("world"), t.path("writable")]).unwrap();
        assert!(discover_bwrap_in(&[], Some(&only_bad), &trust).is_err());
    }

    #[test]
    fn origin_paths_and_transitive_needs_resolve() {
        let t = Tree::new();
        let host = t.host();
        let zlib = t.elf(
            "root/nix/store/zzz-zlib/lib/libz.so.1",
            Synth::native().soname("libz.so.1"),
        );
        let program = t.elf(
            "app/bin/ba-daemon",
            Synth::native()
                .needs(&["libbaku.so"])
                .runpath("$ORIGIN/../lib"),
        );
        let libbaku = t.elf(
            "app/lib/libbaku.so",
            Synth::native()
                .soname("libbaku.so")
                .needs(&["libfoo.so.1"])
                .runpath("$ORIGIN:$ORIGIN/lib/sub"),
        );
        t.elf(
            "app/lib/lib/sub/libfoo.so.1",
            Synth::native()
                .needs(&["libbar.so.2"])
                .runpath("${ORIGIN}/../../plugins"),
        );
        let bar = t.elf(
            "app/lib/plugins/libbar.so.2",
            Synth::native()
                .needs(&["libz.so.1"])
                .runpath("/nix/store/zzz-zlib/lib"),
        );
        let app = t.path("app/lib");
        let roots = [
            Root::new(&program, "/app/bin/ba-daemon"),
            Root::new(&libbaku, "/app/lib/libbaku.so"),
        ];
        let plan = RuntimePlan::resolve(&host, &roots, Some(&app), Device::Cpu).unwrap();
        assert_eq!(
            plan.file_binds,
            binds(&[("/nix/store/zzz-zlib/lib/libz.so.1", &zlib)])
        );
        assert!(!plan.use_syslib);

        // The walk really reaches the end of the $ORIGIN chain.
        std::fs::remove_file(&bar).unwrap();
        let error = RuntimePlan::resolve(&host, &roots, Some(&app), Device::Cpu).unwrap_err();
        assert!(format!("{error:#}").contains("libbar.so.2"), "{error:#}");
    }

    #[test]
    fn rpath_is_inherited_but_runpath_is_not() {
        let t = Tree::new();
        let host = t.host();
        let one = t.elf(
            "root/opt/a/libone.so.1",
            Synth::native().needs(&["libtwo.so.1"]),
        );
        let two = t.elf("root/opt/a/libtwo.so.1", Synth::native());
        let resolve = |synth: Synth| {
            let program = t.elf("app/bin/ba-daemon", synth);
            let result = RuntimePlan::resolve(
                &host,
                &[Root::new(&program, "/app/bin/ba-daemon")],
                None,
                Device::Cpu,
            );
            std::fs::remove_file(program).unwrap();
            result
        };

        let plan = resolve(Synth::native().needs(&["libone.so.1"]).rpath("/opt/a")).unwrap();
        assert_eq!(
            plan.file_binds,
            binds(&[("/opt/a/libone.so.1", &one), ("/opt/a/libtwo.so.1", &two)])
        );

        let error = resolve(Synth::native().needs(&["libone.so.1"]).runpath("/opt/a")).unwrap_err();
        assert!(format!("{error:#}").contains("libtwo.so.1"), "{error:#}");

        // An object with its own DT_RUNPATH stops inheriting DT_RPATH.
        std::fs::remove_file(&one).unwrap();
        t.elf(
            "root/opt/a/libone.so.1",
            Synth::native()
                .needs(&["libtwo.so.1"])
                .runpath("/opt/empty"),
        );
        let error = resolve(Synth::native().needs(&["libone.so.1"]).rpath("/opt/a")).unwrap_err();
        assert!(format!("{error:#}").contains("libtwo.so.1"), "{error:#}");
    }

    #[test]
    fn closure_binds_single_files_never_store_roots() {
        let t = Tree::new();
        let host = t.host();
        let foo = t.elf(
            "root/nix/store/aaa-pkg/lib/libfoo.so.1",
            Synth::native().soname("libfoo.so.1"),
        );
        t.file("root/nix/store/aaa-pkg/lib/libunused.so.1", b"x", 0o444);
        t.file("root/nix/store/aaa-pkg/bin/sh", b"x", 0o555);
        t.file("root/nix/store/bbb-python/bin/python3", b"x", 0o555);
        t.chmod("root/nix/store", 0o1775);
        let program = t.elf(
            "app/bin/ba-daemon",
            Synth::native()
                .needs(&["libfoo.so.1"])
                .runpath("/nix/store/aaa-pkg/lib"),
        );
        let plan = RuntimePlan::resolve(
            &host,
            &[Root::new(&program, "/app/bin/ba-daemon")],
            None,
            Device::Cpu,
        )
        .unwrap();
        assert_eq!(
            plan.file_binds,
            binds(&[("/nix/store/aaa-pkg/lib/libfoo.so.1", &foo)])
        );
        for (dest, source) in &plan.file_binds {
            assert!(
                source.is_file(),
                "{} is not a single file",
                source.display()
            );
            assert!(!dest.ends_with("sh") && !dest.to_string_lossy().contains("/bin/"));
        }
    }

    #[test]
    fn closure_rejects_untrusted_dependencies() {
        let t = Tree::new();
        let host = t.host();
        t.file(
            "root/opt/open/libopen.so.1",
            &Synth::native().bytes(),
            0o755,
        );
        t.chmod("root/opt/open", 0o777);
        t.file("root/opt/lib/libgw.so.1", &Synth::native().bytes(), 0o664);
        for (needed, dir) in [("libopen.so.1", "/opt/open"), ("libgw.so.1", "/opt/lib")] {
            let program = t.elf(
                "app/bin/ba-daemon",
                Synth::native().needs(&[needed]).runpath(dir),
            );
            assert!(
                RuntimePlan::resolve(
                    &host,
                    &[Root::new(&program, "/app/bin/ba-daemon")],
                    None,
                    Device::Cpu
                )
                .is_err(),
                "{needed}"
            );
            std::fs::remove_file(program).unwrap();
        }
    }

    #[test]
    fn closure_rejects_forbidden_and_conflicting_destinations() {
        let t = Tree::new();
        let host = t.host();
        let a = t.file("root/opt/x/liba.so", b"a", 0o444);
        let b = t.file("root/opt/x/libb.so", b"b", 0o444);
        let mut closure = Closure::new(&host, None, &[]);
        for dest in [
            "/run/x.so",
            "/var/run/x.so",
            "/home/user/x.so",
            "/root/x.so",
            "/app/lib/x.so",
            "/app/bin/x",
            "/app/syslib/nested/x.so",
            "/app/other.so",
            "/proc/x",
            "/tmp/x.so",
            "/jobs/x.so",
            "relative.so",
            "/opt/../etc/x.so",
            "/",
        ] {
            assert!(closure.insert_bind(Path::new(dest), &a).is_err(), "{dest}");
        }
        assert!(
            closure
                .insert_bind(Path::new("/opt/x/libq.so"), &a)
                .unwrap()
        );
        assert!(
            !closure
                .insert_bind(Path::new("/opt/x/libq.so"), &a)
                .unwrap()
        );
        assert!(
            closure
                .insert_bind(Path::new("/opt/x/libq.so"), &b)
                .is_err()
        );
        assert!(
            closure
                .insert_bind(Path::new("/opt/x/libq.so/inner"), &a)
                .is_err()
        );
        assert!(closure.insert_bind(Path::new("/opt/x"), &a).is_err());
        assert!(
            closure
                .insert_bind(Path::new("/app/syslib/liba.so"), &a)
                .unwrap()
        );

        // A search hit under /run lands in /app/syslib instead.
        let sw = t.elf("root/run/current-system/sw/lib/libsw.so.1", Synth::native());
        let program = t.elf(
            "app/bin/ba-daemon",
            Synth::native()
                .needs(&["libsw.so.1"])
                .runpath("/run/current-system/sw/lib"),
        );
        let plan = RuntimePlan::resolve(
            &host,
            &[Root::new(&program, "/app/bin/ba-daemon")],
            None,
            Device::Cpu,
        )
        .unwrap();
        assert_eq!(plan.file_binds, binds(&[("/app/syslib/libsw.so.1", &sw)]));
        assert!(plan.use_syslib);
        let env = child_env(plan.use_syslib);
        let library_path = env
            .iter()
            .find(|(key, _)| *key == "LD_LIBRARY_PATH")
            .unwrap();
        assert_eq!(library_path.1, "/app/lib:/app/lib/lib:/app/syslib");
    }

    #[test]
    fn runtime_root_links_must_stay_inside() {
        let t = Tree::new();
        let host = t.host();
        let outside = t.elf("outside/libfoo.so.1", Synth::native());
        t.elf("app/lib/libbaku.so", Synth::native());
        t.dir("app/lib/5.3");
        t.link("app/lib/libfoo.so.1", &outside);
        let program = t.elf("app/bin/ba-daemon", Synth::native().needs(&["libfoo.so.1"]));
        let app = t.path("app/lib");
        let error = RuntimePlan::resolve(
            &host,
            &[Root::new(&program, "/app/bin/ba-daemon")],
            Some(&app),
            Device::Cpu,
        )
        .unwrap_err();
        assert!(format!("{error:#}").contains("escapes"), "{error:#}");

        // An in-tree link is fine.
        std::fs::remove_file(t.path("app/lib/libfoo.so.1")).unwrap();
        let inside = t.elf("app/lib/lib/libfoo.so.1.2", Synth::native());
        t.link("app/lib/libfoo.so.1", "lib/libfoo.so.1.2");
        let plan = RuntimePlan::resolve(
            &host,
            &[Root::new(&program, "/app/bin/ba-daemon")],
            Some(&app),
            Device::Cpu,
        )
        .unwrap();
        assert!(plan.file_binds.is_empty());
        assert!(inside.is_file());

        // libbaku.so itself may not escape either.
        std::fs::remove_file(t.path("app/lib/libbaku.so")).unwrap();
        t.link("app/lib/libbaku.so", &outside);
        assert!(check_lib(&app).is_err());
    }

    #[cfg(target_arch = "x86_64")]
    const LOADER: &str = "ld-linux-x86-64.so.2";
    #[cfg(target_arch = "aarch64")]
    const LOADER: &str = "ld-linux-aarch64.so.1";

    #[test]
    fn nix_ld_interpreter_is_replaced_by_the_real_loader() {
        let t = Tree::new();
        let host = t.host();
        let shim = t.file("root/nix/store/sss-nix-ld/libexec/nix-ld", b"shim", 0o555);
        t.link(&format!("root/lib64/{LOADER}"), &shim);
        let loader = t.elf(
            &format!("root/nix/store/ggg-glibc/lib/{LOADER}"),
            Synth::native().soname(LOADER),
        );
        t.link("root/run/current-system/sw/share/nix-ld/lib/ld.so", &loader);
        let libc = t.elf(
            "root/nix/store/ggg-glibc/lib/libc.so.6",
            Synth::native().soname("libc.so.6").needs(&[LOADER]),
        );
        let stdcpp = t.elf(
            "root/nix/store/ccc-gcc/lib/libstdc++.so.6",
            Synth::native()
                .needs(&["libgcc_s.so.1", "libc.so.6"])
                .runpath("/nix/store/ccc-gcc/lib:/nix/store/ggg-glibc/lib"),
        );
        let gcc = t.file(
            "root/nix/store/ccc-gcc/lib/libgcc_s.so.1",
            &Synth::native().bytes(),
            0o444,
        );
        t.link(
            "root/run/current-system/sw/share/nix-ld/lib/libstdc++.so.6",
            &stdcpp,
        );
        let program = t.elf(
            "app/bin/ba-daemon",
            Synth::native().interp(&format!("/lib64/{LOADER}")).needs(&[
                "libc.so.6",
                "libstdc++.so.6",
                LOADER,
            ]),
        );
        let plan = RuntimePlan::resolve(
            &host,
            &[Root::new(&program, "/app/bin/ba-daemon")],
            None,
            Device::Cpu,
        )
        .unwrap();
        let interp = format!("/lib64/{LOADER}");
        assert_eq!(
            plan,
            RuntimePlan {
                fhs_usr: false,
                suppress_lib: false,
                suppress_lib64: true,
                file_binds: binds(&[
                    (&interp, &loader),
                    ("/app/syslib/libc.so.6", &libc),
                    ("/app/syslib/libstdc++.so.6", &stdcpp),
                    ("/nix/store/ccc-gcc/lib/libgcc_s.so.1", &gcc),
                ]),
                use_syslib: true,
            }
        );

        // Without a real loader the shim cannot be replaced: refuse.
        std::fs::remove_file(t.path("root/run/current-system/sw/share/nix-ld/lib/ld.so")).unwrap();
        assert!(
            RuntimePlan::resolve(
                &host,
                &[Root::new(&program, "/app/bin/ba-daemon")],
                None,
                Device::Cpu
            )
            .is_err()
        );
    }

    #[test]
    fn fhs_layout_needs_no_extra_binds() {
        let t = Tree::new();
        let host = t.host();
        t.elf(
            &format!("root/usr/lib/{LOADER}"),
            Synth::native().soname(LOADER),
        );
        t.link("root/lib64", "usr/lib");
        t.elf(
            "root/usr/lib/libc.so.6",
            Synth::native().soname("libc.so.6").needs(&[LOADER]),
        );
        t.elf(
            "root/usr/lib/libm.so.6",
            Synth::native().needs(&["libc.so.6"]),
        );
        // A 32-bit copy first in the search order is skipped like ld.so does.
        let mut old = Synth::native();
        old.class = 1;
        t.elf("root/usr/lib/libold.so.1", old);
        t.elf("root/usr/lib64/libold.so.1", Synth::native());
        t.file("root/etc/ld.so.cache", b"cache", 0o644);
        let program = t.elf(
            "app/bin/ba-daemon",
            Synth::native().interp(&format!("/lib64/{LOADER}")).needs(&[
                "libc.so.6",
                "libm.so.6",
                "libold.so.1",
                "libvendor.so.1",
            ]),
        );
        let roots = [Root::new(&program, "/app/bin/ba-daemon")];
        let plan = RuntimePlan::resolve(&host, &roots, None, Device::Cpu).unwrap();
        assert_eq!(
            plan,
            RuntimePlan {
                fhs_usr: true,
                ..RuntimePlan::default()
            }
        );
        let env = child_env(plan.use_syslib);
        let library_path = env
            .iter()
            .find(|(key, _)| *key == "LD_LIBRARY_PATH")
            .unwrap();
        assert_eq!(library_path.1, "/app/lib:/app/lib/lib");

        // A mixed layout: an FHS name pointing out of the mounted trees is
        // bound as one verified file where the loader still finds it.
        let vendor = t.elf("root/opt/vendor/libvendor.so.1", Synth::native());
        t.link("root/usr/lib/libvendor.so.1", &vendor);
        let plan = RuntimePlan::resolve(&host, &roots, None, Device::Cpu).unwrap();
        assert_eq!(
            plan.file_binds,
            binds(&[("/app/syslib/libvendor.so.1", &vendor)])
        );

        // Without ld.so.cache an unresolved name is refused.
        std::fs::remove_file(t.path("root/usr/lib/libvendor.so.1")).unwrap();
        std::fs::remove_file(t.path("root/etc/ld.so.cache")).unwrap();
        let error = RuntimePlan::resolve(&host, &roots, None, Device::Cpu).unwrap_err();
        assert!(format!("{error:#}").contains("libvendor.so.1"), "{error:#}");
    }

    #[test]
    fn non_fhs_interpreter_is_bound_at_its_own_path() {
        let t = Tree::new();
        let host = t.host();
        let interp = "/gnu/store/ggg-glibc-2.41/lib/ld-linux.so";
        let loader = t.elf(&format!("root{interp}"), Synth::native().soname(LOADER));
        let libc = t.elf(
            "root/gnu/store/ggg-glibc-2.41/lib/libc.so.6",
            Synth::native().soname("libc.so.6"),
        );
        let program = t.elf(
            "app/bin/ba-daemon",
            Synth::native()
                .interp(interp)
                .runpath("/gnu/store/ggg-glibc-2.41/lib")
                .needs(&["libc.so.6"]),
        );
        let plan = RuntimePlan::resolve(
            &host,
            &[Root::new(&program, "/app/bin/ba-daemon")],
            None,
            Device::Cpu,
        )
        .unwrap();
        assert_eq!(
            plan.file_binds,
            binds(&[
                (interp, &loader),
                ("/gnu/store/ggg-glibc-2.41/lib/libc.so.6", &libc)
            ])
        );
        assert!(!plan.suppress_lib && !plan.suppress_lib64 && !plan.fhs_usr && !plan.use_syslib);

        // Without DT_RUNPATH pointing at the interpreter's directory (e.g., a
        // relocated loader), libc is placed in `/app/syslib` so LD_LIBRARY_PATH
        // reaches it regardless of compiled-in default search paths.
        let relocated = t.elf(
            "app/bin/relocated",
            Synth::native().interp(interp).needs(&["libc.so.6"]),
        );
        let plan = RuntimePlan::resolve(
            &host,
            &[Root::new(&relocated, "/app/bin/ba-daemon")],
            None,
            Device::Cpu,
        )
        .unwrap();
        assert_eq!(
            plan.file_binds,
            binds(&[(interp, &loader), ("/app/syslib/libc.so.6", &libc)])
        );
        assert!(plan.use_syslib);
    }

    #[test]
    fn nvidia_files_are_bound_individually_for_nvidia_lanes_only() {
        let t = Tree::new();
        let host = t.host();
        let lib = "root/nix/store/ddd-graphics-drivers/lib";
        let cuda = t.elf(&format!("{lib}/libcuda.so.1"), Synth::native());
        let optix = t.elf(&format!("{lib}/libnvoptix.so.1"), Synth::native());
        let models = t.file(&format!("{lib}/nvoptix.bin"), b"models", 0o444);
        let glx = t.elf(
            "root/nix/store/eee-nvidia/lib/libGLX_nvidia.so.0",
            Synth::native(),
        );
        let icd = t.file(
            "root/nix/store/ddd-graphics-drivers/share/vulkan/icd.d/nvidia_icd.x86_64.json",
            br#"{"ICD":{"library_path":"/nix/store/eee-nvidia/lib/libGLX_nvidia.so.0"}}"#,
            0o444,
        );
        t.file(
            "root/nix/store/ddd-graphics-drivers/lib/libamdhip64.so",
            b"x",
            0o444,
        );
        t.link(
            "root/run/opengl-driver",
            t.path("root/nix/store/ddd-graphics-drivers"),
        );
        let program = t.elf("app/bin/ba-daemon", Synth::native());
        let roots = [Root::new(&program, "/app/bin/ba-daemon")];

        let cpu = RuntimePlan::resolve(&host, &roots, None, Device::Cpu).unwrap();
        assert!(cpu.file_binds.is_empty());

        let plan = RuntimePlan::resolve(&host, &roots, None, Device::Optix).unwrap();
        assert_eq!(
            plan.file_binds,
            binds(&[
                ("/app/syslib/libcuda.so.1", &cuda),
                ("/app/syslib/libnvoptix.so.1", &optix),
                ("/app/syslib/nvoptix.bin", &models),
                ("/etc/vulkan/icd.d/nvidia_icd.x86_64.json", &icd),
                ("/nix/store/eee-nvidia/lib/libGLX_nvidia.so.0", &glx),
                (NVOPTIX_MODELS, &models),
            ])
        );
        let cuda_plan = RuntimePlan::resolve(&host, &roots, None, Device::Cuda).unwrap();
        assert!(!cuda_plan.file_binds.contains_key(Path::new(NVOPTIX_MODELS)));
        assert!(cuda_plan.use_syslib);
        assert!(
            plan.file_binds
                .keys()
                .chain(cuda_plan.file_binds.keys())
                .all(|dest| !dest.starts_with("/run") && !dest.to_string_lossy().contains("hip"))
        );
    }

    #[test]
    fn this_test_binary_has_a_verified_closure() {
        let exe = std::env::current_exe().unwrap();
        let plan = RuntimePlan::resolve(
            &Host::system(),
            &[Root::new(&exe, "/app/bin/ba-daemon")],
            None,
            Device::Cpu,
        )
        .unwrap();
        for (dest, source) in &plan.file_binds {
            assert!(check_dest(dest).is_ok(), "{}", dest.display());
            assert!(
                std::fs::symlink_metadata(source).unwrap().is_file(),
                "{}",
                source.display()
            );
        }
    }

    #[test]
    fn inputs_are_canonicalized_but_names_and_scenes_stay_strict() {
        let t = Tree::new();
        let daemon = t.elf("install/bin/ba-daemon", Synth::native());
        t.link("profile/bin/ba-daemon", &daemon);
        assert_eq!(
            check_program(&t.path("profile/bin/ba-daemon")).unwrap(),
            daemon
        );

        let wrapped = t.elf("install/bin/.ba-daemon-wrapped", Synth::native());
        t.link("wrapper/bin/ba-daemon", &wrapped);
        assert!(check_program(&t.path("wrapper/bin/ba-daemon")).is_err());
        assert!(check_program(&wrapped).is_err());
        let other = t.elf("install/bin/other", Synth::native());
        assert!(check_program(&other).is_err());
        t.link("named/other", &daemon);
        assert!(check_program(&t.path("named/other")).is_err());
        assert!(check_program(Path::new("bin/ba-daemon")).is_err());

        let lib = t.dir("install/lib");
        t.elf("install/lib/libbaku.so", Synth::native());
        t.dir("install/lib/5.3");
        t.link("profile/lib", &lib);
        assert_eq!(check_lib(&t.path("profile/lib")).unwrap(), lib);
        assert!(check_lib(Path::new("install/lib")).is_err());

        let scene = t.file("scene.blend", b"scene", 0o644);
        assert!(check_scene(&scene).is_ok());
        t.link("scene-link.blend", &scene);
        assert!(check_scene(&t.path("scene-link.blend")).is_err());
    }

    #[test]
    fn already_loaded_libraries_are_reused_by_downstream_objects() {
        let t = Tree::new();
        let host = t.host();
        let stdcpp = t.elf(
            "root/nix/store/ccc-gcc/lib/libstdc++.so.6",
            Synth::native().soname("libstdc++.so.6"),
        );
        let program = t.elf(
            "app/bin/ba-daemon",
            Synth::native()
                .needs(&["libbaku.so"])
                .runpath("$ORIGIN/../lib"),
        );
        let libbaku = t.elf(
            "app/lib/libbaku.so",
            Synth::native()
                .soname("libbaku.so")
                .needs(&["libstdc++.so.6", "libtbb.so.12"])
                .runpath("$ORIGIN:$ORIGIN/lib:/nix/store/ccc-gcc/lib"),
        );
        // Bundled library has only `$ORIGIN` RUNPATH, no GCC path, yet needs
        // `libstdc++.so.6` which `libbaku.so` already loaded.
        t.elf(
            "app/lib/lib/libtbb.so.12",
            Synth::native()
                .soname("libtbb.so.12")
                .needs(&["libstdc++.so.6"])
                .runpath("$ORIGIN"),
        );
        let app = t.path("app/lib");
        let roots = [
            Root::new(&program, "/app/bin/ba-daemon"),
            Root::new(&libbaku, "/app/lib/libbaku.so"),
        ];
        let plan = RuntimePlan::resolve(&host, &roots, Some(&app), Device::Cpu).unwrap();
        assert_eq!(
            plan.file_binds,
            binds(&[("/nix/store/ccc-gcc/lib/libstdc++.so.6", &stdcpp)])
        );
        assert!(!plan.use_syslib);
    }

    #[test]
    fn relocated_fallback_library_keeps_host_origin_for_transitive_needs() {
        let t = Tree::new();
        let mut host = t.host();
        host.fallback = vec![PathBuf::from("/opt/vendor/lib")];
        let foo = t.elf(
            "root/opt/vendor/lib/libfoo.so.1",
            Synth::native()
                .soname("libfoo.so.1")
                .needs(&["libbar.so.1"])
                .runpath("$ORIGIN/private"),
        );
        let bar = t.elf(
            "root/opt/vendor/lib/private/libbar.so.1",
            Synth::native()
                .soname("libbar.so.1")
                .needs(&["libbaz.so.1"])
                .runpath("${ORIGIN}/deep"),
        );
        let baz = t.elf(
            "root/opt/vendor/lib/private/deep/libbaz.so.1",
            Synth::native().soname("libbaz.so.1"),
        );
        let program = t.elf("app/bin/ba-daemon", Synth::native().needs(&["libfoo.so.1"]));
        let plan = RuntimePlan::resolve(
            &host,
            &[Root::new(&program, "/app/bin/ba-daemon")],
            None,
            Device::Cpu,
        )
        .unwrap();
        assert_eq!(
            plan.file_binds,
            binds(&[
                ("/app/syslib/libfoo.so.1", &foo),
                ("/app/syslib/libbar.so.1", &bar),
                ("/app/syslib/libbaz.so.1", &baz),
            ])
        );
        assert!(plan.use_syslib);

        // A profile symlink into another prefix preserves the profile directory
        // for `$ORIGIN` (matching glibc `RTLD_DI_ORIGIN`), while still binding
        // the verified canonical target files.
        host.fallback = vec![PathBuf::from("/opt/profile/lib")];
        let store_foo = t.elf(
            "root/nix/store/aaa-foo/lib/libprof.so.1",
            Synth::native()
                .soname("libprof.so.1")
                .needs(&["libhelper.so.1"])
                .runpath("$ORIGIN/private"),
        );
        t.link("root/opt/profile/lib/libprof.so.1", &store_foo);
        let store_helper = t.elf(
            "root/nix/store/bbb-helper/lib/libhelper.so.1",
            Synth::native().soname("libhelper.so.1"),
        );
        t.link("root/opt/profile/lib/private/libhelper.so.1", &store_helper);
        let linked_prog = t.elf(
            "app/bin/ba-daemon-prof",
            Synth::native().needs(&["libprof.so.1"]),
        );
        let plan = RuntimePlan::resolve(
            &host,
            &[Root::new(&linked_prog, "/app/bin/ba-daemon")],
            None,
            Device::Cpu,
        )
        .unwrap();
        assert_eq!(
            plan.file_binds,
            binds(&[
                ("/app/syslib/libprof.so.1", &store_foo),
                ("/app/syslib/libhelper.so.1", &store_helper),
            ])
        );
        assert!(plan.use_syslib);

        // A directory symlink in the searched fallback path must be followed
        // before collapsing `..` in `$ORIGIN/../private` (matching glibc).
        host.fallback = vec![PathBuf::from("/opt/vendor-link/lib")];
        let rel_lib = t.elf(
            "root/opt/releases/v3/lib/libver.so.1",
            Synth::native()
                .soname("libver.so.1")
                .needs(&["libpriv.so.1"])
                .runpath("$ORIGIN/../private"),
        );
        let rel_priv = t.elf(
            "root/opt/releases/v3/private/libpriv.so.1",
            Synth::native().soname("libpriv.so.1"),
        );
        t.link(
            "root/opt/vendor-link/lib",
            t.path("root/opt/releases/v3/lib"),
        );
        let dirlink_prog = t.elf(
            "app/bin/ba-daemon-dirlink",
            Synth::native().needs(&["libver.so.1"]),
        );
        let plan = RuntimePlan::resolve(
            &host,
            &[Root::new(&dirlink_prog, "/app/bin/ba-daemon")],
            None,
            Device::Cpu,
        )
        .unwrap();
        assert_eq!(
            plan.file_binds,
            binds(&[
                ("/app/syslib/libver.so.1", &rel_lib),
                ("/app/syslib/libpriv.so.1", &rel_priv),
            ])
        );
        assert!(plan.use_syslib);
    }

    #[test]
    fn probe_cache_reprobes_when_launcher_changes_and_fails_closed() {
        let cache = ProbeCache::new();
        let v1 = VerifiedLauncher {
            path: PathBuf::from("/usr/bin/bwrap"),
            dev: 1,
            ino: 100,
        };
        let v2 = VerifiedLauncher {
            path: PathBuf::from("/usr/bin/bwrap"),
            dev: 1,
            ino: 200,
        };
        let mut probes = 0usize;
        let got = cache
            .get(
                |l| {
                    if l.ino == 100 {
                        Ok(())
                    } else {
                        bail!("changed")
                    }
                },
                || {
                    probes += 1;
                    Ok(v1.clone())
                },
            )
            .unwrap();
        assert_eq!(got, v1);
        assert_eq!(probes, 1);

        // Unchanged inode reuses cached probe without re-probing.
        let got = cache
            .get(
                |l| {
                    if l.ino == 100 {
                        Ok(())
                    } else {
                        bail!("changed")
                    }
                },
                || {
                    probes += 1;
                    Ok(v2.clone())
                },
            )
            .unwrap();
        assert_eq!(got, v1);
        assert_eq!(probes, 1);

        // Upgraded inode invalidates cache and runs a fresh probe.
        let got = cache
            .get(
                |l| {
                    if l.ino == 200 {
                        Ok(())
                    } else {
                        bail!("replaced")
                    }
                },
                || {
                    probes += 1;
                    Ok(v2.clone())
                },
            )
            .unwrap();
        assert_eq!(got, v2);
        assert_eq!(probes, 2);

        // A failing re-probe transitions to unavailable (fail-closed).
        assert!(
            cache
                .get(
                    |_| bail!("tampered"),
                    || {
                        probes += 1;
                        bail!("probe refused")
                    }
                )
                .is_err()
        );
        assert_eq!(probes, 3);
        assert!(cache.get(|_| Ok(()), || Ok(v2.clone())).is_err());
    }

    #[test]
    fn origin_expansion_is_strict() {
        let origin = Path::new("/app/bin");
        let entries = [
            "",
            "$ORIGIN/../lib",
            "${ORIGIN}/plugins",
            "$ORIGINAL/x",
            "$LIB/x",
            "relative/lib",
            "/opt/a/../b",
            "$ORIGIN/../lib",
        ]
        .map(String::from);
        assert_eq!(
            expand(&entries, origin),
            [
                PathBuf::from("/app/lib"),
                PathBuf::from("/app/bin/plugins"),
                PathBuf::from("/opt/b"),
            ]
        );
    }
}
