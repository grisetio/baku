//! Native containment and pixel parity through the installed renderer.
#![cfg(all(feature = "farm", feature = "script"))]

use ba_commands::{
    HandlerRegistry, SessionState, handlers::render::render_farm_unit, render_export,
};
use ba_farm::{Device, Product, Recipe, Unit, sandbox};
use ba_protocol::BaConfig;
use ba_spec::SpecRegistry;
use blender_sys::BlenderEngine;
use serde_json::{Value, json};
#[cfg(unix)]
use std::process::Stdio;
use std::{fs, path::Path};

fn prepare<'a>(engine: &'a BlenderEngine, device: &str) -> impl FnMut(&str, Value) -> Value + 'a {
    let commands = HandlerRegistry::new();
    let specs = SpecRegistry::load_all();
    let mut state = SessionState::new("farm-child");
    let mut config = BaConfig::default();
    let mut edit = move |cmd: &str, params: Value| {
        commands
            .dispatch(cmd, &params, engine, &mut state, &mut config, &specs)
            .unwrap()
    };
    edit("session.reset", json!({"width":256,"height":144}));
    edit(
        "script.run",
        json!({"params":{"device":device}, "code":r#"
        const sc=C.scene;
        sc.render.engine='CYCLES';
        sc.cycles.device=params.device;
        sc.cycles.use_denoising=false;
        sc.render.dither_intensity=0;
        const cam=D.objects.new('Cam', D.cameras.new('Cam'));
        sc.collection.objects.link(cam);
        cam.location=[4,-4,3];
        cam.rotation_euler=Vector([0,0,0]).sub(cam.location).to_track_quat('-Z','Y').to_euler();
        sc.camera=cam;
        await bpy.ops.mesh.primitive_cube_add({size:1.4});
        const light=D.objects.new('Key',D.lights.new('Key','POINT'));
        sc.collection.objects.link(light);
        light.data.energy=800;
        light.location=[3,-2,4];
        return true;"#}),
    );
    edit
}

// A container can prohibit nested user namespaces. Verify the kernel's
// refusal independently; a broken farm launcher alone must never count as
// an unsupported host.
#[cfg(target_os = "linux")]
fn namespaces_denied() -> bool {
    use std::os::unix::fs::MetadataExt;
    // Same lookup order as the launcher; only probe a root-owned non-writable
    // executable. No host program is needed because the namespace refusal
    // happens before bubblewrap execs anything.
    let verified = |path: &Path| {
        fs::metadata(path).is_ok_and(|meta| {
            meta.is_file()
                && meta.uid() == 0
                && meta.mode() & 0o022 == 0
                && meta.mode() & 0o111 != 0
        })
    };
    let fixed = [
        "/usr/bin/bwrap",
        "/run/wrappers/bin/bwrap",
        "/run/current-system/sw/bin/bwrap",
        "/run/current-system/profile/bin/bwrap",
    ]
    .map(std::path::PathBuf::from);
    let mut bwrap = None;
    for candidate in fixed {
        match fs::symlink_metadata(&candidate) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            _ => {
                if !verified(&candidate) {
                    return false;
                }
                bwrap = Some(candidate);
                break;
            }
        }
    }
    let bwrap = bwrap.or_else(|| {
        std::env::var_os("PATH")
            .map(|value| std::env::split_paths(&value).collect::<Vec<_>>())
            .unwrap_or_default()
            .into_iter()
            .filter(|dir| dir.is_absolute())
            .map(|dir| dir.join("bwrap"))
            .find(|path| verified(path))
    });
    let Some(bwrap) = bwrap else {
        return false;
    };
    let Ok(probe) = std::process::Command::new(bwrap)
        .args([
            "--unshare-user",
            "--info-fd",
            "1",
            "--chdir",
            "/",
            "--",
            "/__no_program",
        ])
        .env_clear()
        .output()
    else {
        return false;
    };
    !probe.status.success()
        && String::from_utf8_lossy(&probe.stderr)
            .contains("No permissions to create a new namespace")
}

fn cpu_child(dir: &Path, scene: &[u8], task: &Value) -> Option<Vec<u8>> {
    let daemon = Path::new(env!("CARGO_BIN_EXE_ba-daemon"));
    let library = blender_sys::loaded_lib_path();
    let lib = library.parent().unwrap();
    let input = dir.join("scene.blend");
    fs::write(&input, scene).unwrap();
    let output = dir.join("out");
    #[cfg(unix)]
    {
        let launch = sandbox::command(daemon, lib, &input, &output, Device::Cpu);
        #[cfg(target_os = "linux")]
        if !sandbox::available(Device::Cpu) && namespaces_denied() {
            assert!(
                launch.is_err(),
                "a refused namespace must not produce a command"
            );
            assert!(!output.exists(), "a refused launch must not create a frame");
            eprintln!("kernel denied a user namespace: checked fail-closed refusal");
            return None;
        }
        let mut child = launch.unwrap().stdin(Stdio::piped()).spawn().unwrap();
        let mut owner = child.stdin.take().unwrap();
        ba_protocol::write_frame(&mut owner, task).unwrap();
        let result = child.wait_with_output().unwrap();
        drop(owner);
        assert!(
            result.status.success(),
            "{}: {}",
            result.status,
            String::from_utf8_lossy(&result.stderr)
        );
        Some(sandbox::read_output(&output).unwrap())
    }
    #[cfg(windows)]
    {
        use std::time::{Duration, Instant};
        fs::create_dir(&output).unwrap();
        let mut job =
            sandbox::windows::Job::spawn(daemon, lib, &input, &output, Device::Cpu).unwrap();
        job.start(&ba_protocol::encode_frame(task).unwrap())
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(120);
        loop {
            if let Some(success) = job.try_wait().unwrap() {
                assert!(success, "AppContainer renderer refused unit");
                break;
            }
            assert!(Instant::now() < deadline, "AppContainer renderer timed out");
            std::thread::sleep(Duration::from_millis(30));
        }
        Some(sandbox::read_output(&output).unwrap())
    }
}

fn reference_task() -> Value {
    let recipe = Recipe {
        device: Device::Cpu,
        product: Product::Sequence,
        width: 64,
        height: 64,
        percentage: 100,
        samples: 1,
    };
    let unit = Unit {
        ordinal: 0,
        frame: 1,
        recipe_index: 0,
    };
    json!({"recipe":recipe,"unit":unit,"probe":true})
}

#[test]
fn desktop_process_even_with_a_valid_probe_is_refused_before_blender_init() {
    let temp = tempfile::tempdir().unwrap();
    let (reader, mut writer) = std::io::pipe().unwrap();
    ba_protocol::write_frame(&mut writer, &reference_task()).unwrap();
    drop(writer);
    let result = std::process::Command::new(env!("CARGO_BIN_EXE_ba-daemon"))
        .arg("--render-child")
        .current_dir(temp.path())
        .stdin(reader)
        .output()
        .unwrap();
    let message = String::from_utf8_lossy(&result.stderr);
    assert_eq!(result.status.code(), Some(1), "{message}");
    assert!(
        message.contains("not bubblewrap's init")
            || message.contains("missing syscall filter")
            || message.contains("missing Seatbelt")
            || message.contains("not in an AppContainer"),
        "{message}"
    );
    assert!(!temp.path().join(sandbox::FRAME_FILE).exists());
}

#[cfg(windows)]
#[test]
fn windows_contained_cycles_reference() {
    let temp = tempfile::tempdir().unwrap();
    let png = cpu_child(temp.path(), b"baku/reference/1", &reference_task()).unwrap();
    ba_farm::png::validate(&png, [64, 64]).unwrap();
}

#[test]
fn cpu_child_enforces_containment_pixel_parity_and_export_policy() {
    let root = tempfile::tempdir().unwrap();
    let engine = BlenderEngine::init_default(false).unwrap();
    let mut edit = prepare(&engine, "CPU");
    let before = edit("session.info", json!({"digest":true}));
    let scene = render_export::seal(&engine, root.path()).expect("valid self-contained export");
    let after = edit("session.info", json!({"digest":true}));
    for key in ["digest", "dirty", "filepath", "snapshots_count"] {
        assert_eq!(before[key], after[key], "{key}");
    }
    for product in [Product::Sequence, Product::Tile] {
        let recipe = Recipe {
            product,
            device: Device::Cpu,
            width: 256,
            height: 144,
            percentage: 100,
            samples: 4,
        };
        let unit = Unit {
            ordinal: 1,
            frame: 3,
            recipe_index: 0,
        };
        let dir = root.path().join(format!("{product:?}"));
        fs::create_dir(&dir).unwrap();
        let remote = cpu_child(&dir, &scene, &json!({"recipe":recipe,"unit":unit}));
        let home = render_farm_unit(
            &engine,
            recipe,
            unit,
            &root.path().join(format!("home-{product:?}")),
        )
        .unwrap();
        let checked = ba_farm::png::canonical(&home, [256, 144]).unwrap();
        if let Some(remote) = remote {
            assert!(
                ba_farm::png::canonical(&remote, [256, 144]).unwrap() == checked,
                "child pixels changed"
            );
        }
        fs::write(root.path().join("outside.png"), checked).unwrap();
    }
    edit(
        "script.run",
        json!({"code":"D.images.load(params.path); return true;","params":{"path":root.path().join("outside.png")}}),
    );
    let error = render_export::seal(&engine, root.path()).unwrap_err();
    assert_eq!(error, render_export::ASSET_OUTSIDE_ROOT);
    sealed_fluid_take_seeks_out_of_order_and_restores_proxies(&engine);
}

#[cfg(target_os = "macos")]
#[tokio::test]
#[ignore = "requires exclusive local Metal test capacity"]
async fn contained_metal_reference() {
    use std::time::Duration;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        process::Command,
        time::timeout,
    };

    assert_eq!(std::env::var("BAKU_GPU").as_deref(), Ok("1"));
    let root = tempfile::tempdir().unwrap();
    let work = root.path().canonicalize().unwrap();
    // This process never initializes a GPU. Only the Seatbelt child does.
    let scene = {
        let engine = BlenderEngine::init_default(false).unwrap();
        let _editor = prepare(&engine, "GPU");
        render_export::seal(&engine, &work).unwrap()
    };
    let input = work.join("scene.blend");
    fs::write(&input, b"baku/reference/1").unwrap();
    let output = work.join("out");
    let library = blender_sys::loaded_lib_path();
    let daemon = Path::new(env!("CARGO_BIN_EXE_ba-daemon"));
    let recipe = Recipe {
        device: Device::Metal,
        product: Product::Sequence,
        width: 64,
        height: 64,
        percentage: 100,
        samples: 1,
    };
    let unit = Unit {
        ordinal: 0,
        frame: 1,
        recipe_index: 0,
    };
    let command = sandbox::command(
        daemon,
        library.parent().unwrap(),
        &input,
        &output,
        Device::Metal,
    )
    .unwrap();
    let mut child = Command::from(command)
        .kill_on_drop(true)
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    let mut requests = child.stdin.take().unwrap();
    let mut replies = child.stdout.take().unwrap();
    let production = Recipe {
        width: 128,
        height: 72,
        ..recipe
    };
    for (probe, recipe, unit) in [
        (true, recipe, unit),
        (false, production, unit),
        (
            false,
            production,
            Unit {
                ordinal: 1,
                frame: 2,
                ..unit
            },
        ),
    ] {
        let request = ba_protocol::encode_frame(&json!({
            "recipe":recipe, "unit":unit, "probe":probe, "retain":true
        }))
        .unwrap();
        requests.write_all(&request).await.unwrap();
        let reply: Value = timeout(Duration::from_secs(600), async {
            let len = replies.read_u32().await.unwrap();
            assert!((1..=2048).contains(&len));
            let mut bytes = vec![0; len as usize];
            replies.read_exact(&mut bytes).await.unwrap();
            serde_json::from_slice(&bytes).unwrap()
        })
        .await
        .expect("no Metal receipt");
        assert_eq!(reply["unit"], json!(unit));
        let start = reply["started_us"].as_u64().unwrap();
        assert!(start > 0 && reply["ended_us"].as_u64().unwrap() >= start);
        let image = sandbox::read_output(&output).unwrap();
        ba_farm::png::validate(&image, recipe.dimensions().unwrap()).unwrap();
        fs::remove_file(output.join(sandbox::FRAME_FILE)).unwrap();
        if probe {
            // Only the broker can replace the trusted warm-up placeholder.
            fs::write(&input, &scene).unwrap();
        }
    }
    drop(requests);
    let status = timeout(Duration::from_secs(5), child.wait())
        .await
        .expect("orphaned Metal child")
        .unwrap();
    assert_eq!(status.code(), Some(125), "child must stop on parent EOF");
}

/// A worker can play the sealed copy after the home files are gone.
fn sealed_fluid_take_seeks_out_of_order_and_restores_proxies(engine: &BlenderEngine) {
    use ba_commands::render_export::fluids::Bundle;
    use ba_fluid_gpu::{
        export::{BfluidFrame, write_bfluid_file},
        gas_solver::GasVolumeFrame,
        mesher::FluidMesh,
        vdb_writer::write_vdb_bytes,
    };
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let cache = root.join("take");
    fs::create_dir(&cache).unwrap();
    for frame in 1..=4 {
        let mesh = FluidMesh {
            positions: vec![[frame as f32, 0., 0.], [0., 1., 0.], [0., 0., 0.]],
            normals: vec![[0., 0., 1.]; 3],
            velocities: vec![[0.; 3]; 3],
            indices: vec![0, 1, 2],
            ..Default::default()
        };
        write_bfluid_file(
            &cache.join(format!("frame_{frame:04}.bfluid")),
            &BfluidFrame {
                frame,
                mesh,
                ..Default::default()
            },
        )
        .unwrap();
        let gas = GasVolumeFrame {
            frame,
            resolution: [8; 3],
            domain_min: [0.; 3],
            voxel_size: 0.1,
            active_bricks: vec![],
            total_density: 0.,
            max_temp_k: 300.,
            step_ms: 0.,
        };
        fs::write(
            cache.join(format!("smoke_{frame:04}.vdb")),
            write_vdb_bytes(&gas, false).unwrap(),
        )
        .unwrap();
    }
    engine.file_reset(128, 128, 1, 24).unwrap();
    let handlers = HandlerRegistry::new();
    let specs = SpecRegistry::load_all();
    let mut state = SessionState::new("farm-fluid-test");
    let mut cfg = BaConfig::default();
    let mut script = |code: &str| {
        handlers
            .dispatch(
                "script.run",
                &json!({"code":code}),
                engine,
                &mut state,
                &mut cfg,
                &specs,
            )
            .unwrap()["result"]
            .clone()
    };
    script(
        r#"
    const s=C.scene; s.render.engine="CYCLES";
    const camera=D.objects.new("Cam",D.cameras.new("Cam"));
    s.collection.objects.link(camera); camera.location=[0,0,5]; s.camera=camera;
    const ob=D.objects.new("Water",D.meshes.new("Proxy"));
    s.collection.objects.link(ob);
    ob["baku_fluid_sequence_dir"]="//take";
    const v=D.volumes.new("Mist"); s.collection.objects.link(D.objects.new("Smoke",v));
    v.filepath="//take/smoke_0001.vdb"; v.is_sequence=true;
    v.frame_start=1; v.frame_duration=4; v.frame_offset=0;
    "#,
    );
    engine
        .file_save(root.join("main.blend"), false, false)
        .unwrap();
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(
            cache.join("frame_0001.bfluid"),
            cache.join("frame_0005.bfluid"),
        )
        .unwrap();
        assert!(matches!(
            Bundle::capture(engine, &root, &[5], true),
            Err(render_export::ASSET_OUTSIDE_ROOT)
        ));
    }
    let layers = root.join("layers");
    fs::create_dir(&layers).unwrap();
    ba_fluid_gpu::sequence::write_test_take(&layers).unwrap();
    script(
        r#"
    for(const layer of ["liquid","spray","wetting","thin_film","shallow_water","foam"]) {
        const data = layer === "foam" ? D.pointclouds.new("Drops") : D.meshes.new(layer);
        const ob = D.objects.new(layer,data);
        C.scene.collection.objects.link(ob);
        ob["baku_fluid_layer"] = layer;
        ob["baku_fluid_sequence_dir"] = "//layers";
    }
    "#,
    );
    engine
        .file_save(root.join("main.blend"), false, false)
        .unwrap();
    // A second scene's out-of-range proxy must not block the active one.
    script(
        r#"
        const unused=D.objects.new("Elsewhere",D.meshes.new("Unused"));
        const other=D.scenes.new("Other"); other.render.engine="CYCLES"; other.collection.objects.link(unused);
        unused["baku_fluid_sequence_dir"]="//absent";
    "#,
    );
    let local = ba_commands::render_export::fluids::Local::discover(engine)
        .unwrap()
        .unwrap();
    local.bind(engine, 2).unwrap().finish().unwrap();

    // Instance-only objects count. The explicitly named liquid pattern
    // must win over the neighboring, valid but unrelated layer manifest.
    for frame in 1..=4 {
        fs::copy(
            cache.join(format!("frame_{frame:04}.bfluid")),
            layers.join(format!("alternate_{frame:04}.bfluid")),
        )
        .unwrap();
    }
    script(
        r#"
        const group=D.collections.new("Instances");
        const proxy=D.objects.new("Explicit",D.meshes.new("InstanceMesh"));
        group.objects.link(proxy);
        proxy["baku_fluid_path"]="//layers/alternate_0001.bfluid";
        const instance=D.objects.new("Instance",null);
        C.scene.collection.objects.link(instance);
        instance.instance_type="COLLECTION"; instance.instance_collection=group;
    "#,
    );
    let local = ba_commands::render_export::fluids::Local::discover(engine)
        .unwrap()
        .unwrap();
    let bound = local.bind(engine, 2).unwrap();
    assert_eq!(
        script("return D.objects['Explicit'].data.vertices[0].co[0];"),
        2.0
    );
    bound.finish().unwrap();

    // Local playback may use a sibling take, even though it is outside
    // the export root. Missing later samples are not opened on frame 1.
    let nested = root.join("nested");
    fs::create_dir(&nested).unwrap();
    engine
        .file_save(nested.join("local.blend"), false, false)
        .unwrap();
    script(
        r#"
        D.objects['Water']["baku_fluid_sequence_dir"]="//../take";
        D.objects['Explicit']["baku_fluid_path"]="//../layers/alternate_0001.bfluid";
        for(const name of ["liquid","spray","wetting","thin_film","shallow_water","foam"])
            D.objects[name]["baku_fluid_sequence_dir"]="//../layers";
    "#,
    );
    let local = ba_commands::render_export::fluids::Local::discover(engine)
        .unwrap()
        .unwrap();
    local.bind(engine, 1).unwrap().finish().unwrap();
    assert!(local.bind(engine, 5).is_err());
    engine
        .file_save(root.join("main.blend"), false, false)
        .unwrap();
    script(
        r#"
        D.objects['Water']["baku_fluid_sequence_dir"]="//take";
        D.objects['Explicit']["baku_fluid_path"]="//layers/alternate_0001.bfluid";
        for(const name of ["liquid","spray","wetting","thin_film","shallow_water","foam"])
            D.objects[name]["baku_fluid_sequence_dir"]="//layers";
        D.volumes['Mist'].filepath="//take/smoke_0001.vdb";
    "#,
    );
    let sidecar = layers.join("spray_0001.scalars");
    let saved = fs::read(&sidecar).unwrap();
    fs::remove_file(&sidecar).unwrap();
    assert_eq!(
        Bundle::capture(engine, &root, &[1], true).err(),
        Some(render_export::MISSING_DATA)
    );
    fs::write(sidecar, saved).unwrap();
    // Different proxy clocks in one scene: a hold and reverse on a strided
    // index, a separate unindexed take, and unchanged scene-time VDB/Water.
    script(
        r#"
        D.objects['Explicit']["baku_fluid_frames"]="[4,2,1,3]";
        D.objects['liquid']["baku_fluid_frames"]="[4,3,3,2]";
    "#,
    );
    let local = ba_commands::render_export::fluids::Local::discover(engine)
        .unwrap()
        .unwrap();
    let bound = local.bind(engine, 1).unwrap();
    let mapped = script(
        "return [D.objects['Explicit'].data.vertices[0].co[0],D.objects['liquid'].data.attributes.get('foam').data[0].value];",
    );
    assert_eq!(mapped[0].as_f64(), Some(4.));
    assert_eq!(mapped[1].as_f64(), Some(0.75));
    bound.finish().unwrap();
    engine
        .file_save(root.join("main.blend"), false, false)
        .unwrap();
    let take = Bundle::capture(engine, &root, &[1, 2, 3, 4], true)
        .unwrap()
        .unwrap();
    assert!(take.external());
    assert!(take.bytes.ends_with(b"BAFLUID1"));
    fs::remove_dir_all(layers).unwrap();
    let incoming = root.join("worker.blend");
    fs::write(&incoming, &take.bytes).unwrap();
    fs::remove_dir_all(&cache).unwrap();
    let remote = root.join("worker");
    fs::create_dir(&remote).unwrap();
    let mut task = reference_task();
    task["probe"] = json!(false);
    task["unit"]["frame"] = json!(2);
    if let Some(png) = cpu_child(&remote, &take.bytes, &task) {
        ba_farm::png::validate(&png, [64, 64]).unwrap();
    }
    engine.file_open_copy(&incoming).unwrap();
    let mut transferred = memmap2::MmapMut::map_anon(take.bytes.len()).unwrap();
    transferred.copy_from_slice(&take.bytes);
    drop(take);
    let take = Bundle::parse(transferred.make_read_only().unwrap()).unwrap();
    take.eligible(engine).unwrap();
    for frame in [4, 1, 3, 2] {
        let guard = take.bind(engine, frame, &root).unwrap();
        assert_eq!(
            script("return D.objects['Explicit'].data.vertices[0].co[0];").as_f64(),
            Some([4., 2., 1., 3.][frame as usize - 1])
        );
        let attributes = script(
            r#"
            const field = (layer,key) => D.objects[layer].data.attributes.get(key).data[0].value;
            const film = D.objects["thin_film"].data.attributes.get("thickness");
            return [field("liquid","foam"),field("spray","kind"),field("spray","film_radius"),
                field("wetting","receiver"),Math.max(...Array.from(film.data, v => v.value)),
                field("shallow_water","height"),
                field("foam","kind"),field("foam","wall_limit")];"#,
        );
        let sample = if frame < 3 { 1.0 } else { 3.0 };
        assert_eq!(attributes[0], if frame == 4 { 0.25 } else { 0.75 });
        assert_eq!(attributes[1], 1.0);
        assert_eq!(attributes[2], attributes[7]);
        assert_eq!(attributes[3], 0.0);
        assert!((attributes[4].as_f64().unwrap() - 0.01 * sample).abs() < 1e-6);
        assert!(attributes[5].is_number());
        assert_eq!(attributes[6], 1.0);
        let actual = script(
            "return [D.objects['Water'].data.vertices[0].co[0],D.volumes['Mist'].filepath];",
        );
        assert_eq!(actual[0].as_f64(), Some(frame as f64));
        let file = actual[1].as_str().unwrap();
        assert!(std::path::Path::new(file).starts_with(&root));
        assert!(fs::metadata(file).unwrap().len() > 0);
        guard.finish().unwrap();
        assert_eq!(
            script(
                "return [D.objects['foam'].data.name,D.objects['wetting'].data.vertices.length];"
            ),
            json!(["Drops", 0])
        );
        assert_eq!(
            script("return [D.objects['Water'].data.name,D.volumes['Mist'].is_sequence];"),
            json!(["Proxy", true])
        );
        assert!(!std::path::Path::new(file).exists());
    }
}
