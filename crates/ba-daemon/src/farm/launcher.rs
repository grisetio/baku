//! Trusted half of a render lane. Only this process can see the user slot
//! domain. The sandbox waits for a typed frame until admission succeeds.
use super::child;
use anyhow::{Context, Result, ensure};
use ba_farm::{
    CancellationToken, Device, Hash, MAX_IMAGE, Recipe, Unit, broker::Cohort, sandbox,
    wire::Reason, worker::Renderer,
};
use ba_protocol::BaConfig;
use ba_supervisor::{Permit, gpu_slot};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
#[cfg(unix)]
use tokio::io::AsyncWriteExt;

fn fingerprint(h: &mut Sha256, path: &Path) -> Result<()> {
    let mut file = fs::File::open(path)?;
    let metadata = file.metadata()?;
    ensure!(
        metadata.is_file() && metadata.len() > 0,
        "missing runtime resource"
    );
    h.update(metadata.len().to_be_bytes());
    let mut buf = vec![0; 256 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(())
}

pub(super) fn known_release() -> bool {
    let commit = env!("BA_FARM_COMMIT");
    commit.len() == 40
        && commit.bytes().all(|b| b.is_ascii_hexdigit())
        && !env!("BA_BUILD_COMMIT").ends_with("-dirty")
}

/// Common source, exact shim and colour resources bind the preview ABI.
/// Native executables, driver and device class remain in the lane profile.
/// Different native profiles require a common release and a paired-frame
/// comparison on this scene before a worker can receive a production lease.
pub(super) fn cohort(device: Device, mixed: bool) -> Result<Cohort> {
    let mut h = Sha256::new();
    h.update(b"baku/render/1:bundle/1:");
    let commit = env!("BA_FARM_COMMIT");
    h.update(commit);
    h.update(env!("BA_BUILD_VERSION"));
    h.update([u8::from(cfg!(feature = "script"))]);
    let patch = blender_sys::lib_patch().context("unknown Blender shim")?;
    ensure!(
        patch.len() == 64 && patch.bytes().all(|b| b.is_ascii_hexdigit()),
        "unknown shim ABI"
    );
    h.update(patch);
    let lib = blender_sys::loaded_lib_path();
    let base = lib.parent().context("library directory")?;
    #[cfg(windows)]
    let base = if base.join("5.3").is_dir() {
        base.to_path_buf()
    } else {
        base.parent().context("install root")?.join("lib")
    };
    fingerprint(
        &mut h,
        &base.join("5.3/datafiles/colormanagement/config.ocio"),
    )?;
    if mixed {
        ensure!(known_release(), "unknown release identity");
        h.update(if device == Device::Cpu {
            b"mixed-cpu/1"
        } else {
            b"mixed-gpu/1"
        });
    }
    let common: Hash = h.clone().finalize().into();
    h.update(std::env::consts::OS);
    h.update(std::env::consts::ARCH);
    fingerprint(&mut h, &std::env::current_exe()?)?;
    fingerprint(&mut h, &lib)?;
    let native: Hash = h.finalize().into();
    let abi = if mixed { common } else { native };
    let mut profile = Sha256::new();
    profile.update(native);
    profile.update(device.backend());
    #[cfg(target_os = "macos")]
    for key in [c"machdep.cpu.brand_string", c"kern.osversion"] {
        let mut value = [0u8; 256];
        let mut n = value.len();
        // SAFETY: the supplied read-only sysctl name and bounded destination
        // are valid for the call, and no replacement value is passed.
        ensure!(
            unsafe {
                libc::sysctlbyname(
                    key.as_ptr(),
                    value.as_mut_ptr().cast(),
                    &mut n,
                    std::ptr::null_mut(),
                    0,
                )
            } == 0
                && n <= value.len(),
            "unknown Apple GPU profile"
        );
        profile.update(&value[..n]);
    }
    #[cfg(target_os = "linux")]
    if device == Device::Cpu {
        let info = fs::read_to_string("/proc/cpuinfo")?;
        for line in info.lines().take_while(|l| !l.is_empty()).filter(|l| {
            l.starts_with("model name") || l.starts_with("flags") || l.starts_with("Features")
        }) {
            profile.update(line);
        }
    } else if matches!(device, Device::Optix | Device::Cuda) {
        // Deliberately omit serial numbers, UUIDs and PCI addresses.
        let driver = fs::read_to_string("/proc/driver/nvidia/version")?;
        let mut cards = fs::read_dir("/proc/driver/nvidia/gpus")?;
        let card = cards.next().context("no NVIDIA card")??;
        ensure!(cards.next().is_none(), "uncertified multi-card profile");
        let info = fs::read_to_string(card.path().join("information"))?;
        let model = info
            .lines()
            .find(|l| l.starts_with("Model:"))
            .context("unknown NVIDIA device")?;
        profile.update(driver);
        profile.update(model);
    } else if device == Device::Hip {
        let card = sandbox::hip::detect()?;
        let module = match fs::read_to_string("/sys/module/amdgpu/version") {
            Ok(version) => Some(version),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(e.into()),
        };
        hip_profile(
            &mut profile,
            (card.vendor, card.device, card.revision),
            &card.runtime,
            &fs::read_to_string("/proc/sys/kernel/osrelease")?,
            module.as_deref(),
        )?;
    }
    #[cfg(windows)]
    if device != Device::Cpu {
        let adapters = super::windows_gpu::adapters().unwrap_or_default();
        return Ok(Cohort {
            abi,
            device,
            profile: super::windows_gpu::profile(profile, device, &adapters),
        });
    }
    Ok(Cohort {
        abi,
        device,
        profile: profile.finalize().into(),
    })
}

/// Binds the model, kernel driver and exact HIP runtime. Deliberately omit
/// serials, unique IDs, PCI addresses, KFD GPU IDs and every path.
#[cfg(target_os = "linux")]
fn hip_profile(
    h: &mut Sha256,
    (vendor, device, revision): (u16, u16, u8),
    runtime: &Path,
    kernel: &str,
    module: Option<&str>,
) -> Result<()> {
    h.update(vendor.to_be_bytes());
    h.update(device.to_be_bytes());
    h.update([revision]);
    h.update((kernel.len() as u64).to_be_bytes());
    h.update(kernel);
    h.update([u8::from(module.is_some())]);
    if let Some(module) = module {
        h.update((module.len() as u64).to_be_bytes());
        h.update(module);
    }
    fingerprint(h, runtime)
}

#[cfg(target_os = "linux")]
#[test]
fn hip_profile_is_stable_anonymous_and_driver_bound() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let [a, b, c] = ["a", "b", "c"].map(|n| dir.path().join(n));
    fs::write(&a, b"hip runtime 6.4")?;
    fs::write(&b, b"hip runtime 6.4")?;
    fs::write(&c, b"hip runtime 7.0")?;
    let profile = |device, revision, runtime: &Path, kernel, module| -> Result<Hash> {
        let mut h = Sha256::new();
        hip_profile(&mut h, (0x1002, device, revision), runtime, kernel, module)?;
        Ok(h.finalize().into())
    };
    let base = profile(0x744c, 0xc8, &a, "6.8.0\n", None)?;
    assert_eq!(base, profile(0x744c, 0xc8, &a, "6.8.0\n", None)?);
    // The same runtime bytes at another location yield the same profile.
    assert_eq!(base, profile(0x744c, 0xc8, &b, "6.8.0\n", None)?);
    for other in [
        profile(0x7448, 0xc8, &a, "6.8.0\n", None)?,
        profile(0x744c, 0xc0, &a, "6.8.0\n", None)?,
        profile(0x744c, 0xc8, &a, "6.9.0\n", None)?,
        profile(0x744c, 0xc8, &a, "6.8.0\n", Some("6.10.5\n"))?,
        profile(0x744c, 0xc8, &c, "6.8.0\n", None)?,
    ] {
        assert_ne!(base, other);
    }
    Ok(())
}

pub(super) struct Launcher {
    #[cfg(target_os = "macos")]
    pub pool: super::metal::Pool,
    pub exe: PathBuf,
    pub ready: AtomicBool,
    pub demand: fs::File,
    pub config: BaConfig,
    pub state: PathBuf,
    pub device: Device,
    pub running: Arc<AtomicBool>,
}

impl Renderer for Launcher {
    #[cfg(target_os = "macos")]
    async fn retire(&self) {
        if self.device == Device::Metal {
            self.ready.store(false, Ordering::Release);
            self.pool.retire().await;
        }
    }
    async fn warmup(&self) -> Result<(), Reason> {
        if self.ready.load(Ordering::Acquire) {
            return self.residency_credit();
        }
        let task = child::Task::probe(self.device);
        let stop = CancellationToken::new();
        let _guard = stop.clone().drop_guard();
        let result = self.launch(None, task, stop).await?;
        ba_farm::png::validate(&result, [64, 64]).map_err(|_| Reason::NoSandbox)?;
        self.ready.store(true, Ordering::Release);
        Ok(())
    }

    fn contained(&self) -> bool {
        // Device nodes can appear after login. Recheck on each connection.
        sandbox::available(self.device)
    }

    fn busy(&self) -> bool {
        #[cfg(target_os = "macos")]
        if self.pool.pressure() {
            return true;
        }
        let gpu = self.device != Device::Cpu;
        !self.contained()
            || ba_supervisor::farm::local_priority(&self.demand)
            || if self.running.load(Ordering::Acquire) {
                gpu_slot::farm_pressure(&self.config, gpu)
            } else {
                gpu_slot::farm_busy(&self.config, gpu) || self.residency_credit().is_err()
            }
    }

    async fn render(
        &self,
        scene: Arc<tempfile::TempPath>,
        recipe: Recipe,
        unit: Unit,
        stop: CancellationToken,
    ) -> Result<Vec<u8>, Reason> {
        if !self.contained() || self.device != recipe.device {
            return Err(Reason::NoSandbox);
        }
        if !self.ready.load(Ordering::Acquire) {
            return Err(Reason::Warming);
        }
        self.launch(
            Some(scene),
            child::Task {
                recipe,
                unit,
                probe: false,
                #[cfg(target_os = "macos")]
                retain: self.device == Device::Metal,
            },
            stop,
        )
        .await
    }
}

impl Launcher {
    fn residency_credit(&self) -> Result<(), Reason> {
        if !matches!(self.device, Device::Cpu | Device::Metal)
            && !Permit::has_idle_capacity(
                self.config.max_gpu_sessions,
                &ba_supervisor::gpu_slot_prefix(&self.config),
            )
            .unwrap_or(false)
        {
            return Err(Reason::LocalPriority);
        }
        Ok(())
    }

    #[cfg(target_os = "macos")]
    pub fn busy_during_render(&self) -> bool {
        ba_supervisor::farm::local_priority(&self.demand)
            || gpu_slot::farm_pressure(&self.config, true)
    }
    async fn launch(
        &self,
        scene: Option<Arc<tempfile::TempPath>>,
        task: child::Task,
        stop: CancellationToken,
    ) -> Result<Vec<u8>, Reason> {
        #[cfg(target_os = "macos")]
        if self.device == Device::Metal {
            return self.pool.run(self, scene, task, stop).await;
        }
        let exe = self.exe.clone();
        let cfg = self.config.clone();
        let dir = self.state.clone();
        let running = self.running.clone();
        // A dropped connection cancels the task, but never drops its kernel
        // admission handles while the child might still be alive.
        let _cancel = stop.clone().drop_guard();
        let failure = if task.probe {
            Reason::NoSandbox
        } else {
            Reason::Failed
        };
        tokio::spawn(async move {
            let result = render(&cfg, &dir, &exe, scene, task, stop, &running).await;
            running.store(false, Ordering::Release);
            match result {
                Ok(Some(png)) => Ok(png),
                Ok(None) => Err(Reason::LocalPriority),
                Err(e) if disk_full(&e) => Err(Reason::CacheFull),
                Err(e) if e.is::<child::BackendUnavailable>() => Err(Reason::Failed),
                Err(_) => Err(failure),
            }
        })
        .await
        .map_err(|_| failure)?
    }
}

fn disk_full(error: &anyhow::Error) -> bool {
    error.chain().any(|e| {
        e.downcast_ref::<std::io::Error>().is_some_and(|e| {
            e.kind() == std::io::ErrorKind::StorageFull
                || (cfg!(windows) && matches!(e.raw_os_error(), Some(39 | 112)))
        })
    })
}

#[test]
fn staging_disk_full_survives_context() {
    assert!(disk_full(
        &anyhow::Error::from(std::io::Error::from(std::io::ErrorKind::StorageFull))
            .context("copy DLL")
    ));
    assert!(!disk_full(&anyhow::anyhow!("render failed")));
}

async fn render(
    cfg: &BaConfig,
    state: &Path,
    exe: &Path,
    scene: Option<Arc<tempfile::TempPath>>,
    task: child::Task,
    stop: CancellationToken,
    running: &AtomicBool,
) -> Result<Option<Vec<u8>>> {
    let scratch = super::scratch::create(state)?;
    let output = scratch.path().join("out");
    let input = match &scene {
        // Seatbelt requires the input and output to be private siblings.
        #[cfg(target_os = "macos")]
        Some(path) => {
            let input = scratch.path().join("scene.blend");
            tokio::fs::copy(&**path, &input).await?;
            input
        }
        #[cfg(not(target_os = "macos"))]
        Some(path) => path.to_path_buf(),
        None => {
            let input = scratch.path().join("scene.blend");
            tokio::fs::write(&input, b"baku/reference/1").await?;
            input
        }
    };
    let lib = blender_sys::loaded_lib_path();
    #[cfg(unix)]
    let command = sandbox::command(
        exe,
        lib.parent().context("runtime")?,
        &input,
        &output,
        task.recipe.device,
    )?;
    let gpu = task.recipe.device != Device::Cpu;
    let permit = if gpu {
        let prefix = ba_supervisor::gpu_slot_prefix(cfg);
        let Some(p) = Permit::try_acquire_idle_capacity(cfg.max_gpu_sessions, &prefix)
            .map_err(anyhow::Error::msg)?
        else {
            return Ok(None);
        };
        // Staging now owns this permit. Do not count ourselves as local
        // pressure while the private runtime is being copied.
        running.store(true, Ordering::Release);
        Some(p)
    } else {
        None
    };
    #[cfg(windows)]
    {
        // Staging the private DLL tree can take seconds. Keep the control
        // runtime free for heartbeats and cancellation. Neither the source
        // scene nor the broker's receiving directory gets a container ACE.
        let frame = ba_protocol::encode_frame(&task)?;
        let daemon = exe.to_owned();
        let destination = output.clone();
        let mut job = tokio::task::spawn_blocking(move || {
            fs::create_dir(&destination)?;
            sandbox::windows::Job::spawn(
                &daemon,
                lib.parent().context("runtime")?,
                &input,
                &destination,
                task.recipe.device,
            )
        })
        .await??;
        // Job::spawn returns a suspended process already in its kill-on-close
        // job. Do not start it if the lease expired during staging.
        if stop.is_cancelled() {
            job.kill()?;
            return Ok(None);
        }
        let slot = gpu_slot::farm_try_acquire(cfg, gpu, job.id()).map_err(anyhow::Error::msg)?;
        let Some(slot) = slot else {
            job.kill()?;
            return Ok(None);
        };
        running.store(true, Ordering::Release);
        if let Err(error) = job.start(&frame) {
            job.kill()?;
            return Err(error);
        }
        let deadline = tokio::time::Instant::now() + Duration::from_secs(600);
        loop {
            if let Some(success) = job.try_wait()? {
                if task.probe && job.exit_code() == Some(child::BACKEND_UNAVAILABLE as u32) {
                    return Err(anyhow::anyhow!(child::BackendUnavailable));
                }
                ensure!(success, "render child refused unit");
                break;
            }
            if stop.is_cancelled()
                || tokio::time::Instant::now() >= deadline
                || permit
                    .as_ref()
                    .is_some_and(|p| p.contended() || p.requested())
            {
                job.kill()?;
                return Ok(None);
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        drop(slot);
        drop(permit);
        Ok(Some(sandbox::read_output(&output)?))
    }
    #[cfg(unix)]
    {
        let mut process = tokio::process::Command::from(command)
            .kill_on_drop(true)
            .stdin(Stdio::piped())
            .stdout(if cfg!(target_os = "linux") {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stderr(if cfg!(test) {
                Stdio::inherit()
            } else {
                Stdio::null()
            })
            .spawn()?;
        let pid = match render_pid(&mut process).await {
            Ok(pid) => pid,
            Err(error) => {
                let _ = process.kill().await;
                return Err(error);
            }
        };
        let slot = gpu_slot::farm_try_acquire(cfg, gpu, pid);
        let Ok(Some(slot)) = slot else {
            process.kill().await?;
            return Ok(None);
        };
        running.store(true, Ordering::Release);
        let frame = ba_protocol::encode_frame(&task)?;
        let mut pipe = process.stdin.take().context("sandbox pipe")?;
        if let Err(error) = pipe.write_all(&frame).await {
            let _ = process.kill().await;
            return Err(error.into());
        }
        // Darwin uses EOF to fence an orphaned renderer. The other launchers
        // have kernel lifetime handles (PID namespace or Job Object).
        #[cfg(not(target_os = "macos"))]
        drop(pipe);
        let pressure = async {
            loop {
                tokio::time::sleep(Duration::from_millis(250)).await;
                if permit
                    .as_ref()
                    .is_some_and(|p| p.contended() || p.requested())
                {
                    break;
                }
            }
        };
        let success = tokio::select! {
            biased;
            _ = stop.cancelled() => { process.kill().await?; false }
            _ = pressure, if gpu => { process.kill().await?; return Ok(None); }
            _ = tokio::time::sleep(Duration::from_secs(600)) => { process.kill().await?; false }
            result = process.wait() => {
                let status = result?;
                if task.probe && status.code() == Some(child::BACKEND_UNAVAILABLE) {
                    return Err(anyhow::anyhow!(child::BackendUnavailable));
                }
                status.success()
            },
        };
        drop(slot);
        drop(permit);
        ensure!(success, "render child refused unit");
        Ok(Some(sandbox::read_output(&output)?))
    }
}

/// This stream is the installed launcher's --info-fd. The network and
/// render payload have no access to admission or its PID selection.
#[cfg(target_os = "linux")]
async fn render_pid(child: &mut tokio::process::Child) -> Result<u32> {
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};
    let mut pipe = BufReader::new(child.stdout.take().context("launcher info")?.take(4096));
    let mut header = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), pipe.read_until(b'}', &mut header)).await??;
    #[derive(serde::Deserialize)]
    struct Info {
        #[serde(rename = "child-pid")]
        pid: u32,
    }
    let info: Info = serde_json::from_slice(&header)?;
    ensure!(info.pid > 1, "invalid child PID");
    // The reported PID is the namespace reaper. Its one child is still
    // trusted and blocked on the task pipe. Charge the actual renderer.
    let children = format!("/proc/{0}/task/{0}/children", info.pid);
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            ensure!(
                child.try_wait()?.is_none(),
                "renderer stopped before admission"
            );
            let pids = fs::read_to_string(&children)?;
            let mut pids = pids.split_ascii_whitespace();
            if let Some(pid) = pids.next() {
                let pid = pid.parse::<u32>()?;
                ensure!(pids.next().is_none() && pid > 1, "ambiguous render process");
                if fs::read_to_string(format!("/proc/{pid}/comm"))?.trim() == "ba-daemon" {
                    return Ok(pid);
                }
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await?
}

#[cfg(target_os = "macos")]
async fn render_pid(child: &mut tokio::process::Child) -> Result<u32> {
    child.id().context("child exited before admission")
}

/// The broker doesn't decode remote containers inside a live Blender process.
/// Only losslessly re-encoded bytes enter the journal and home finishing path.
pub(super) fn decode(png: &[u8], dimensions: [u32; 2]) -> Result<Vec<u8>> {
    ensure!(png.len() <= MAX_IMAGE, "oversized PNG");
    let mut command = Command::new(std::env::current_exe()?);
    command
        .arg("--farm-verify")
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut process = command.spawn()?;
    let mut input = process.stdin.take().context("decoder input")?;
    let sent = (|| -> std::io::Result<()> {
        for n in dimensions {
            input.write_all(&n.to_be_bytes())?;
        }
        input.write_all(png)
    })();
    drop(input);
    let mut out = Vec::new();
    process
        .stdout
        .take()
        .context("decoder output")?
        .take(MAX_IMAGE as u64 + 1)
        .read_to_end(&mut out)?;
    let status = process.wait()?;
    sent?;
    ensure!(
        status.success() && (1..=MAX_IMAGE).contains(&out.len()),
        "invalid PNG"
    );
    Ok(out)
}

pub(super) fn verify() -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        for (kind, max) in [
            (libc::RLIMIT_CPU, 30),
            (libc::RLIMIT_AS, 4 << 30),
            (libc::RLIMIT_CORE, 0),
        ] {
            let limit = libc::rlimit {
                rlim_cur: max,
                rlim_max: max,
            };
            // SAFETY: this single-purpose child has no other threads, and limit is initialized.
            ensure!(
                unsafe { libc::setrlimit(kind, &limit) } == 0,
                "decoder limits"
            );
        }
    }
    let mut input = std::io::stdin().lock();
    let mut dims = [0; 2];
    for n in &mut dims {
        let mut bytes = [0; 4];
        input.read_exact(&mut bytes)?;
        *n = u32::from_be_bytes(bytes);
    }
    let mut bytes = Vec::new();
    input.take(MAX_IMAGE as u64 + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= MAX_IMAGE, "oversized PNG");
    std::io::stdout()
        .lock()
        .write_all(&ba_farm::png::canonical(&bytes, dims)?)?;
    Ok(())
}

#[tokio::test]
async fn cached_warmup_withholds_credit_until_residency_returns() {
    let root = tempfile::tempdir().unwrap();
    let prefix = root.path().join("gpu");
    let lane = Launcher {
        #[cfg(target_os = "macos")]
        pool: Default::default(),
        config: BaConfig {
            max_gpu_sessions: 1,
            gpu_slot_prefix: Some(prefix.clone()),
            ..Default::default()
        },
        device: Device::Cuda,
        state: root.path().into(),
        exe: PathBuf::new(),
        running: Default::default(),
        ready: AtomicBool::new(true),
        demand: ba_supervisor::farm::demand_file(root.path()).unwrap(),
    };
    let held = Permit::try_acquire_idle_capacity(1, &prefix)
        .unwrap()
        .unwrap();
    for _ in 0..2 {
        assert_eq!(lane.warmup().await, Err(Reason::LocalPriority));
    }
    drop(held);
    assert_eq!(lane.warmup().await, Ok(()));
}
