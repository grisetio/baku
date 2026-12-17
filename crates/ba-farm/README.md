# Render workers

`ba` and `ba-daemon` in a standard build include the worker commands. A normal
session checks the existing host configuration's `farm` bit. Pairing and the
two internal broker modes own the network, not the editor or the MCP server.

## Pair two machines

1. On the worker run `ba worker join`. Send its printed **public ID** to the
   home operator. Leave the hidden input prompt open.
2. On home run `ba --session film worker host <public-id>`. Omit `--session`
   for the normal default. The grant shares that logical session's entire
   exact scene with that machine, including unused datablocks, packed media,
   texts and source path strings. Use separate sessions for separate trust
   groups.
3. Deliver the one-use `bakuwrk…` line through a trusted private channel. Paste
   it at the prompt and compare the displayed home ID. The ticket is bound to
   this worker's Ed25519 ID and expires in five minutes or on a home restart.
   A provisioner can pipe a single private line into `ba worker join -`;
   the worker ID goes to stderr. Keep the ticket out of command arguments,
   shell history, logs, task messages and environment variables.
4. Check `ba status` on home. `warming` includes the contained reference
   render. `idle` means a peer can pull a lease. A normal `render.sequence`
   or `render.contact_sheet` can now use that capacity. No shared filesystem
   or per-render worker selection is involved.
5. `ba worker revoke <public-id>` removes that machine's grants and fences
   its in-flight work. The invite ID also works before redemption. On a
   worker, revoke the home ID to remove the pairing and its local cache.
   Previously disclosed bytes cannot be recalled.

Repeat `host` for each allowed session. The session generation survives a park,
but once the document is destroyed a new session with the same name needs
another explicit grant. Already paired peers don't need another ticket.
`ba worker join` resumes the pinned home. On default persistent roots the
administrator also provisions a same-user login service; a private override
of the runtime/config/state tree stays private to that invocation. A stopped
broker preserves trust. The last revoke disables the role.

Direct installs follow the atomic `current` switch on `ba update`. Home finishes
existing runs and the worker finishes its current lease before restarting.
The update receipt reports `farm_restarted` or a `farm_deferred` reason.
Brokers predating this handover need a one-time restart when idle.

## What can run

GPU sequences on clean builds can use different native profiles after a
shared-frame comparison. Strict profiles require the same executable, Blender
library, shim patch, platform, colour profile and Cycles device class. CPU profiling includes the
model and instruction flags on Linux. Linux worker processes require a working
`/usr/bin/bwrap`, user namespaces and seccomp. The NVIDIA profiles (OptiX and CUDA) permit only
a single card, its control node and unified-memory node. AMD HIP needs a
working Vulkan driver and a system ROCm runtime in `/opt/rocm` or the system
library directories. The worker must be able to open `/dev/kfd` and the
matching DRM render node for reading and writing. KFD must report exactly
one GPU, including integrated GPUs. Only HIP exposes the read-only KFD
topology and the selected GPU's PCI attributes to the child. Every GPU
must pass a contained Cycles reference render. No device substitution occurs on retry.

On Apple silicon, Seatbelt limits the process to the read-only install, system
libraries, a sealed input and the current job's private output. Metal uses
only the GPU and system compiler services in the policy. The renderer warms
against a factory scene, opens a single sealed job and exits before another.
The account-wide Metal binary archive cache is disabled, so first use and
rearming can take several minutes. An unavailable boundary or failed
reference render gives `no_sandbox`, never a desktop-user fallback.

Windows probes OptiX, CUDA, HIP or oneAPI inside the same boundary as CPU.
The broker creates a
per-job AppContainer with no network capabilities, a restricted token and
a kill-on-close Job Object. The renderer gets its own noninteractive window
station and desktop for the Blender DLL's Win32 dependencies, including
when launched in a service session. A private runtime copy and the sealed scene
are read-only to the child; the writable scratch tree is separate. Jobs
therefore need local disk space for a copy of the runtime. A Windows
GPU request does not silently switch to the CPU lane.

The supported input is an uncompressed exact copy and its referenced fluid
samples (64 GiB combined). The exporter checks live RNA, packed state, the native BPath walk
and reload identity. Other external assets, linked libraries, simulations, scene
actions, dirty image data or unsafe output nodes stay local. Pack external
assets before retrying. The supported output is 8-bit RGB/RGBA PNG, up to
64 MP and 256 MiB. Small previews, explicit per-cell camera overrides, shader
warmups, image-only sheets, stills, other engines and bakes keep the existing
local path. Missing eligible sheet cells retain their order and duplicates.

For `render.sequence`, `.bfluid` means **Baku Fluid**. On a mesh object set
`baku_fluid_sequence_dir` to `//take` and `baku_fluid_layer` to `liquid`,
`spray`, `wetting`, `thin_film` or `shallow_water`. Spray also supports native
point clouds and carries foam, bubbles and indexed optical attributes. A `baku_fluid_path` such as `//take/frame_0001.bfluid` also
works for numbered liquid files. A different filename pattern selects that
take even beside an unrelated `sequence.json`. Native Volume `.vdb` sequences follow
Blender's start, offset, duration and repeat mode. Local playback reads the
active scene's samples, including collection instances, one frame at a time
without packing an export. For distribution, keep files beneath the
saved scene directory or set `BAKU_FARM_FLUID_ROOT` on home to the absolute
project directory. Links and escaping paths are refused. Requested samples,
the sequence index and referenced scalar companions share the scene's
verified transfer. Workers stage one frame at a time. No shared mount is
needed. These takes bypass the frame store to avoid stale proxy geometry.

Host render settings and output names never become remote commands. The
numeric recipe, exact scene and image receipts travel on `baku/render/1`.
After authorization the worker requests only the missing leaves of one
manifest, verified by SHA-256 and BLAKE3. The local `iroh-blobs` store has
no network protocol or public blob tickets. There is one independently
admitted render child per worker. Foreground requests, queue priority and
residency pressure take precedence. The home actor also takes leases, verifies
every result and owns final publication, labels, image statistics and MP4/audio.
Failed or lost attempts can be recomputed; only the first verified receipt
for an ordinal counts. After two lost worker attempts, home keeps the final
attempt for that frame. A broker or actor crash ends live run authority; retry
the public render. A hash proves byte identity, not that an untrusted operator
rendered honest pixels.

## Local settings and inspection

Direct addresses are the default. Optional `farm-policy.json` in Baku's
configuration directory is read by the broker on activation. For example:

```json
{"relay":true,"mdns":false,"device":"CPU"}
```

To limit one worker to 8 GiB per scene, set `"max_scene_bytes":8589934592`
in its policy. Omit it for the 64 GiB protocol envelope. Home maps private
copies and workers stream verified leaves (up to 4 MiB) into a private spool.
The 8 GiB `iroh-blobs` retention budget is independent: old leaves can be
evicted while a larger scene is staged. Workers check free disk for the spool,
cold cache and, on macOS and Windows, a private sandbox copy. Windows also
counts the private runtime copy. Allow additional space for outputs. Staging time scales with input size.

Check `ba status` → `farm.jobs[].ineligibility` and the render receipt's
`farm_ineligibility` when all frames stayed home. `worker_quota` and
`insufficient_disk` include `required_bytes` and `available_bytes`.
`transfer_slower_than_local` includes the estimated times. Sequence receipts
also report `frame_reuse.enabled` and its first disabling `reason`.

`relay` permits the built-in iroh relay origins. Enable it on both sides
for relay fallback; `relay_bytes` tracks usage including results. `mdns`
opts in to local-IP discovery, never trust. `device` can pin a local profile;
when absent the broker considers the normal GPU policy and supported devices.
`loopback:true` is an isolated test mode, incompatible with relay and mDNS.

### Cross-platform Cycles previews

Use the same clean Baku revision, Blender patch and OCIO configuration.
Wait for `idle` on home and use `render.sequence --device GPU` or `--device AUTO`
(follows the scene). A GPU sequence can distribute across paired GPU workers
automatically. A scene with OptiX denoising enabled uses OpenImageDenoise on
non-OptiX backends for that render only. The saved scene keeps its original setting.

Worker policy `device` can pin one backend. Remove a `"CPU"` pin to restore
GPU-first discovery. `gpu: "off"`, zero GPU slots or `--farm-worker --resume --cpu`
disable GPU use. Local contention yields the same device until capacity returns.
`GPU` tries platform GPU candidates;
`AUTO` can also advertise a CPU lane if no GPU probe succeeds. A worker gets
credit only after its contained reference render passes. A CPU lane never takes
a GPU lease. Set `"mixed":false` on both ends for strict matching, or
`"mixed":true` on both to also allow calibration between CPU profiles.

`ba render.sequence --farm-calibration default` asks each mixed profile
to compute the first actual frame too. Home accepts a mean absolute error
of at most 2 and at least 99.99% of decoded RGB or RGBA channel differences
within 32 on the 0–255 scale. `strict` requires every sample within 32
and the same mean bound. `off` skips this comparison on trusted fleets;
it still checks build compatibility, device readiness and image integrity.
Mixed-profile results never populate the exact Home frame cache, even
when both machines use the same backend.
`ba status` shows `farm.jobs[].calibration[]` with the mean in thousandths
(`mae_milli`), `max`, `p99_99`, `outliers_gt32` and `accepted`. The
extra check never counts as a second accepted frame. Drift keeps the
candidate out of the sequence. `device: "MIXED"` and a warning mean
both GPU backends contributed. A CPU request stays CPU even with this
policy; matching CPU builds can also compare across platforms. Stills
and sheet cells retain the default matching rules. See the
[live Linux/M4 validation](../../CROSS-OS-VALIDATION.md) for results.

`workers.json` holds public identities, grants, revocations and invite digests.
Linux and macOS store the private key in `identity.key` (0600) in the private
config directory (0700, normally `~/.config/baku`). Windows uses user-scope DPAPI.
On macOS, only a missing key with an old `identity.id` triggers a non-interactive
login Keychain read. If it fails, run `security unlock-keychain` and retry. If
access is still denied, stop the broker, back up and move aside `identity.id`
and `workers.json`, then re-pair with a new invitation and `ba worker join`.

The CAS and journals live under the local state
directory's `farm` folder. The bounded status snapshot is stale after 10 s.
`ba status` can display just the farm with tasks disabled. MCP status reports
ID prefixes; there are no worker MCP tools.

## Replaying the farm checks

Run the generated properties and the seeded three-worker model from the
repository root with the usual local Blender runtime available:

```sh
cargo test --manifest-path tear/Cargo.toml --locked --test pbt_farm --test mbt_farm
```

`PBT_SEED` overrides the fixed seeds. The tests use private stores, a
logical lease clock and a process rendezvous for the mid-frame kill.
See [the property catalogue](../../tear/PROPERTIES.md) for the invariants.
`cargo test --locked -p ba-farm --test loopback` exercises the real QUIC path.
