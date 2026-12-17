//! Linux HIP discovery shared by the broker and the sandbox. KFD is global:
//! hiding a second GPU's render node is not a single-card boundary.
use anyhow::{Context, Result, ensure};
use std::ffi::CString;
use std::fs;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};

pub(super) const KFD: &str = "/dev/kfd";
pub(super) const TOPOLOGY: &str = "/sys/devices/virtual/kfd/kfd/topology";

/// Only model information and the runtime are needed outside the launcher.
pub struct Card {
    pub vendor: u16,
    pub device: u16,
    pub revision: u8,
    pub runtime: PathBuf,
    pub(super) minor: u32,
}

pub(super) fn render_node(minor: u32) -> PathBuf {
    PathBuf::from(format!("/dev/dri/renderD{minor}"))
}

pub(super) fn pci_device(minor: u32) -> PathBuf {
    PathBuf::from(format!("/sys/dev/char/226:{minor}/device"))
}

/// A candidate only. The contained Cycles reference must still succeed.
pub fn detect() -> Result<Card> {
    // KFD can have a dynamically allocated major. Compare both numbers to
    // the kernel's registration rather than accepting any misc device.
    let kfd = fs::read_to_string("/sys/class/kfd/kfd/dev")?;
    check_node(Path::new(KFD), kfd.trim())?;
    let minor = render_minor(Path::new(TOPOLOGY))?;
    check_node(&render_node(minor), &format!("226:{minor}"))?;
    let (vendor, device, revision) = pci_model(&pci_device(minor))?;
    Ok(Card {
        vendor,
        device,
        revision,
        runtime: runtime()?,
        minor,
    })
}

fn check_node(path: &Path, expected: &str) -> Result<()> {
    let meta = fs::symlink_metadata(path)?;
    let dev = meta.rdev();
    ensure!(
        meta.file_type().is_char_device()
            && format!("{}:{}", libc::major(dev), libc::minor(dev)) == expected,
        "invalid HIP device: {}",
        path.display()
    );
    // The broker polls availability even when idle. Opening these devices
    // would wake the GPU. Only the contained render needs a driver context.
    let name = CString::new(path.as_os_str().as_encoded_bytes())?;
    let mode = libc::R_OK | libc::W_OK;
    // SAFETY: name is a live NUL-terminated path; no descriptor is opened.
    if unsafe { libc::faccessat(libc::AT_FDCWD, name.as_ptr(), mode, libc::AT_EACCESS) } != 0 {
        return Err(std::io::Error::last_os_error()).with_context(|| path.display().to_string());
    }
    Ok(())
}

fn render_minor(topology: &Path) -> Result<u32> {
    let number = |path| -> Result<u32> { Ok(fs::read_to_string(path)?.trim().parse()?) };
    let generation = || number(topology.join("generation_id"));
    let before = generation()?;
    let mut gpu = None;
    for node in fs::read_dir(topology.join("nodes"))? {
        let node = node?.path();
        if number(node.join("gpu_id"))? != 0 {
            ensure!(gpu.is_none(), "uncertified multi-card HIP profile");
            gpu = Some(node);
        }
    }
    let node = gpu.context("no KFD GPU")?;
    let properties = fs::read_to_string(node.join("properties"))?;
    let mut minors = properties
        .lines()
        .filter_map(|line| line.strip_prefix("drm_render_minor "));
    let minor = minors.next().context("missing DRM minor")?.trim().parse()?;
    ensure!(minor >= 128 && minors.next().is_none(), "invalid DRM minor");
    ensure!(generation()? == before, "KFD topology changed");
    Ok(minor)
}

fn pci_model(pci: &Path) -> Result<(u16, u16, u8)> {
    let read = |name| -> Result<u16> {
        let value = fs::read_to_string(pci.join(name))?;
        let hex = value.trim().strip_prefix("0x").context("invalid PCI ID")?;
        Ok(u16::from_str_radix(hex, 16)?)
    };
    let vendor = read("vendor")?;
    ensure!(vendor == 0x1002, "not an AMD render node");
    Ok((vendor, read("device")?, read("revision")?.try_into()?))
}

// Never load a driver in the broker or search the user's LD_LIBRARY_PATH.
// The child uses this file and, for AMD's packages, its sibling libraries.
fn runtime() -> Result<PathBuf> {
    for root in [
        "/opt/rocm/lib",
        "/opt/rocm/lib64",
        "/usr/lib64",
        "/usr/lib",
        #[cfg(target_arch = "x86_64")]
        "/usr/lib/x86_64-linux-gnu",
        #[cfg(target_arch = "aarch64")]
        "/usr/lib/aarch64-linux-gnu",
    ] {
        for name in ["libamdhip64.so", "libamdhip64.so.7", "libamdhip64.so.6"] {
            let path = Path::new(root).join(name);
            if !path.try_exists()? {
                continue;
            }
            let file = path.canonicalize()?;
            let dir = Path::new(root).canonicalize()?;
            ensure!(
                file.parent() == Some(&dir) && runtime_root(&dir),
                "unexpected HIP runtime location"
            );
            for entry in file.ancestors() {
                let meta = fs::metadata(entry)?;
                ensure!(
                    meta.uid() == 0 && meta.mode() & 0o022 == 0,
                    "untrusted HIP runtime: {}",
                    entry.display()
                );
            }
            ensure!(
                file.is_file() && fs::File::open(&file)?.metadata()?.len() > 0,
                "missing HIP runtime"
            );
            return Ok(file);
        }
    }
    anyhow::bail!("no system HIP runtime")
}

// /opt/rocm often goes through /etc/alternatives. A link must not turn
// the extra library mount into a bind of an arbitrary root-owned tree.
fn runtime_root(dir: &Path) -> bool {
    if dir.starts_with("/usr/lib") || dir.starts_with("/usr/lib64") {
        return true;
    }
    let Some(root) = dir.parent() else {
        return false;
    };
    root.parent() == Some(Path::new("/opt"))
        && root
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n == "rocm" || n.starts_with("rocm-"))
        && matches!(
            dir.file_name().and_then(|n| n.to_str()),
            Some("lib" | "lib64")
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_system_library_directories_can_supply_rocm() {
        for dir in [
            "/opt/rocm/lib",
            "/opt/rocm-7.2.4/lib64",
            "/usr/lib/x86_64-linux-gnu",
        ] {
            assert!(runtime_root(Path::new(dir)));
        }
        for dir in [
            "/",
            "/opt",
            "/etc",
            "/opt/other/lib",
            "/home/user/rocm/lib",
            "/opt/rocm/bin",
        ] {
            assert!(!runtime_root(Path::new(dir)));
        }
    }

    #[test]
    fn kfd_selects_one_gpu_by_its_render_minor() {
        let root = tempfile::tempdir().unwrap();
        let topology = root.path();
        fs::write(topology.join("generation_id"), "1\n").unwrap();
        let node = |index, id| {
            let path = topology.join(format!("nodes/{index}"));
            fs::create_dir_all(&path).unwrap();
            fs::write(path.join("gpu_id"), id).unwrap();
            path
        };
        node(0, "0\n");
        assert!(render_minor(topology).is_err());
        let properties = node(1, "123\n").join("properties");
        for invalid in [
            "",
            "drm_render_minor 1",
            "drm_render_minor 129\ndrm_render_minor 128",
        ] {
            fs::write(&properties, invalid).unwrap();
            assert!(render_minor(topology).is_err());
        }
        fs::write(&properties, "vendor_id 4098\ndrm_render_minor 129\n").unwrap();
        assert_eq!(render_minor(topology).unwrap(), 129);
        node(2, "not a number");
        assert!(render_minor(topology).is_err());
        node(2, "456\n");
        assert!(render_minor(topology).is_err());
    }

    #[test]
    fn drm_requires_an_amd_model() {
        let root = tempfile::tempdir().unwrap();
        let pci = root.path();
        fs::write(pci.join("vendor"), "0x1002\n").unwrap();
        fs::write(pci.join("device"), "0x73bf\n").unwrap();
        fs::write(pci.join("revision"), "0xc1\n").unwrap();
        assert_eq!(pci_model(pci).unwrap(), (0x1002, 0x73bf, 0xc1));
        fs::write(pci.join("vendor"), "0x8086\n").unwrap();
        assert!(pci_model(pci).is_err());
    }

    #[test]
    fn checking_access_does_not_open_the_driver() {
        // Without a controlling terminal /dev/tty permits read/write access
        // but the driver's open would fail with ENXIO.
        let tty = Path::new("/dev/tty");
        if fs::symlink_metadata(tty).is_ok_and(|m| {
            m.file_type().is_char_device() && m.rdev() == libc::makedev(5, 0) && m.mode() & 6 == 6
        }) {
            check_node(tty, "5:0").unwrap();
        }
    }

    #[test]
    fn device_nodes_must_match_the_kernel_registration() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("kfd");
        assert!(check_node(&path, "1:3").is_err());
        std::os::unix::fs::symlink("/dev/null", &path).unwrap();
        assert!(check_node(&path, "1:3").is_err());
        let null = Path::new("/dev/null");
        check_node(null, "1:3").unwrap();
        assert!(check_node(null, "1:4").is_err());
        assert!(check_node(null, "226:3").is_err());
    }
}
