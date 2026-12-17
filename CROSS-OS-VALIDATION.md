# Cross-OS render validation

Linux OptiX and Apple Metal contributed **verified frames concurrently**
on 14 December 2026 (CET). Four `ba render.sequence` calls across two
test pairs published **144 PNGs**. Each file's SHA-256 was checked
independently against the broker's accepted receipt. No relay was used.

## Post-rebase LAN verification

**72 verified frames in two calls.** The release binaries on Linux (RTX
5090, OptiX) and macOS (M4 Max, Metal) came from the same source revision
`20f56f28af8061173480377c61a1ea9085a882af`. Its base was
`75485a1ca924a4e1306bb8f0bc8a5a2e0d34972e`, `origin/dev` at the time of
measurement, after the published `v0.6.1` tag and #185. Both runs used the `crosscheck`
session, the same 36-frame animated scene and the same settings as the
first trial below. The home held one `team-gpu.sh` token. Both sides
enabled mixed previews; neither enabled relay or mDNS. A distinct private
output directory was used per pass. The temporary grants were revoked
on both sides after verification.

| Pass | Path | Ready RTT | Simultaneous RTT | OptiX | Metal | Verified | Retries | Input B | BLAKE3 hits B | Returned B | Relay B | Elapsed ms |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 (cold) | direct | 903 µs | 1,714 µs | 22 | 14 | 36/36 | 0 | 473,000 | 0 | 1,240,812 | 0 | 29,142.75 |
| 2 (warm) | direct | 2,826 µs | 2,890 µs | 19 | 17 | 36/36 | 0 | 33,818 | 439,182 | 1,516,586 | 0 | 60,877.93 |

RTTs are the selected iroh path estimates at readiness and while both
GPUs held leases. Run two reused **439,182 bytes** of verified BLAKE3
leaves, cutting input transfers by **92.85%**. Disk checksums matched all 72
canonical receipts. Both calls returned `device: "MIXED"`. The additional
comparison of frame 1 had a rounded-up MAE of 0.001 and maximum error 2
on both passes. No comparison frame counted toward the 36.

To repeat the on-disk check, capture the completed job's status **before**
submitting the next pass. In the output directory on Linux, with that
snapshot in `status.json`:

```sh
set -eo pipefail
jq -e '.farm.jobs[0] | .stage=="complete" and .verified==36 and
  (.provenance | map(.frame) | sort)==[range(1;37)]' status.json
jq -r '.farm.jobs[0].provenance[] | [.frame,.sha256] | @tsv' status.json |
  awk '{printf "%s  frame_%04d.png\n", $2, $1}' | sha256sum --check --strict
```

Across the two complete passes, independent RGBA8 decoding found 1,787
different channel samples out of 132,710,400 (max 5; MAE 0.000014686).
Command times exclude Metal rearming (about 165 seconds between passes).
The Linux host was under load; these runs measure correctness and actual
overlap. They do not establish a speedup.

**Concurrent rendering.** These intervals bracket render calls through
closed output, in Unix microseconds. The M4 clock offset relative to Linux
was bounded by paired clock observations before and after the sessions.
Using the wider envelope [-517,342, +442,510] µs, including full
observation round trips and a 2 ms rounding margin, the intersections
remain positive even at the extremes (assuming stable clocks).

| Pass | OptiX frame | OptiX interval | Metal frame | Metal interval | Conservative overlap |
|---|---:|---|---:|---|---:|
| cold | 33 | 1797212723704938–1797212724328137 | 32 | 1797212723646449–1797212724663690 | 57,389 µs |
| warm | 23 | 1797212915681223–1797212916565353 | 24 | 1797212915642410–1797212916750367 | 148,105 µs |

<details>
<summary>Rebased <code>ba status</code> farm snapshots (home during both runs, worker after run two)</summary>

The snapshots below shorten the public worker ID, show only the current
job and omit the per-frame arrays. The verification table contains the
frame hashes. The M4 recorded 33 render intervals, including two
comparisons. Its released lease list is empty while it warms again.

**Home, cold**

```json
{
  "farm": {
    "age_ms": 810,
    "epoch": 3,
    "jobs": [
      {
        "cache_hit_bytes": 0,
        "calibration": [
          {
            "accepted": true,
            "device": "METAL",
            "frame": 1,
            "mae_milli": 1,
            "max": 2
          }
        ],
        "cycles": "OPTIX",
        "eta_s": 1,
        "home_frames": 21,
        "in_flight": 2,
        "input_bytes_sent": 473000,
        "job": null,
        "lanes": [
          {
            "id": "80a0f9e37c",
            "verified": 13
          }
        ],
        "output_bytes": 1147191,
        "relay_bytes": 0,
        "retries": 0,
        "session": "crosscheck",
        "stage": "render",
        "total": 36,
        "verified": 34
      }
    ],
    "role": "home",
    "stale": false,
    "workers": [
      {
        "cycles": "OPTIX",
        "id": "home",
        "leased": [
          36
        ],
        "state": "rendering"
      },
      {
        "cache_hit_bytes": 0,
        "cycles": "METAL",
        "id": "80a0f9e37c",
        "input_bytes_sent": 473000,
        "leased": [
          35
        ],
        "path": "direct",
        "reason": null,
        "rtt_ms": 1,
        "rtt_us": 1714,
        "state": "rendering"
      }
    ]
  }
}
```

**Home, warm**

```json
{
  "farm": {
    "age_ms": 1450,
    "epoch": 3,
    "jobs": [
      {
        "cache_hit_bytes": 439182,
        "calibration": [
          {
            "accepted": true,
            "device": "METAL",
            "frame": 1,
            "mae_milli": 1,
            "max": 2
          }
        ],
        "cycles": "OPTIX",
        "eta_s": 2,
        "home_frames": 18,
        "in_flight": 2,
        "input_bytes_sent": 33818,
        "job": null,
        "lanes": [
          {
            "id": "80a0f9e37c",
            "verified": 15
          }
        ],
        "output_bytes": 1329462,
        "relay_bytes": 0,
        "retries": 0,
        "session": "crosscheck",
        "stage": "render",
        "total": 36,
        "verified": 33
      }
    ],
    "role": "home",
    "stale": false,
    "workers": [
      {
        "cycles": "OPTIX",
        "id": "home",
        "leased": [
          34
        ],
        "state": "rendering"
      },
      {
        "cache_hit_bytes": 439182,
        "cycles": "METAL",
        "id": "80a0f9e37c",
        "input_bytes_sent": 506818,
        "leased": [
          35
        ],
        "path": "direct",
        "reason": null,
        "rtt_ms": 2,
        "rtt_us": 2890,
        "state": "rendering"
      }
    ]
  }
}
```

**Worker after the warm run**

```json
{
  "farm": {
    "age_ms": 532,
    "epoch": 3,
    "jobs": [],
    "role": "worker",
    "stale": false,
    "workers": [
      {
        "cache_hit_bytes": 439182,
        "cycles": "METAL",
        "id": "80a0f9e37c",
        "input_bytes_sent": 506818,
        "leased": [],
        "path": "direct",
        "reason": null,
        "rtt_ms": 3,
        "rtt_us": 3046,
        "state": "warming"
      }
    ]
  }
}
```

</details>

<details>
<summary>Rebased frame checksums: all 72 SHA-256 receipts verified on disk</summary>

| Frame | Cold backend | Cold SHA-256 | Warm backend | Warm SHA-256 |
|---:|---|---|---|---|
| 1 | OPTIX | `b5b4948d326ac97400ffc10a71c842cadfd103f6b6996a774bd210cdc7c8e264` | OPTIX | `8339a38c8fbed637f7df8a674955cccd34f24ee20e6cfe5f8c9bcb055f00703a` |
| 2 | OPTIX | `e8be1ec9debdef7705209ce5f8ebe026db64ab14ac5a8e019e1668d23a2e2337` | OPTIX | `ebacff412c5b616509e5e6703ac15fd2887e47f5fcd68dbe369d5541be8d5cd1` |
| 3 | OPTIX | `8bba3a378fd6ca872c349b581c6bf2918eb50e3d74a9fcd776bf23ad23174081` | OPTIX | `f73b240ddbc894e0e2a42eb4950fdd70255353897da209851d973ba34edee5ca` |
| 4 | OPTIX | `ee7d1ad933c009058e5017e9966f26496b1340fa2198ff5bd68267cc1fbb0226` | OPTIX | `02cf6b537a97bf4f823895f1529219cbef2f2e7f196f6604a3072b7695c7c1db` |
| 5 | METAL | `1bffe52003a7d639bc3a03b54f47f1f833c10ac36a5e703b6fc42bd7593c0861` | METAL | `8dc18ef38285bb8ba5f7e79dd99f254933f131932827da977697a044d41ff9c6` |
| 6 | OPTIX | `1514fdcb0148fb1acdf5b9d4d28cc4ba940f3acdebeb88a9d8a58cc8f199e587` | OPTIX | `a8f27d6b8463b0d17cb43fb16ff6a5e6cbea8806f37a4fa0eeeb04b27b030791` |
| 7 | OPTIX | `7282df9531502eca321c19ee9ac27650bac45e6b9f0205a10d9f55131a73dde0` | METAL | `0e06978f4a495ca4408e80a9019c86a152f7e380d07be23c79740db1a69bfa0f` |
| 8 | METAL | `dbba10fcfafcb74c99f28aeacc175540e57b354035396ce7531b3bce0a0a3d14` | OPTIX | `f87beec1e5401ff4f2f5785c428f334a20d94b32c0d73da8e2a5155ab9f2a885` |
| 9 | OPTIX | `d8b12c4cfd5ea3761c9948a20b0c3465c641ffdd39d801dac8ef5218cdf80ff4` | METAL | `4074cf7265c288baaa956a5abd3e1a5026944c753e1943effc00db70e1459efb` |
| 10 | OPTIX | `234ac2e1e9d0dd8a0d97a0ccdeae5787d2e27a451ed2d70ef4e8f31900aa80f9` | OPTIX | `3d3896469c03ec790f9f47dd67420edce3df1cbdc877e2490f23d89da0434c3b` |
| 11 | METAL | `8678768cca4880172f6bd468258d6d3c15036ba8c0c6dc6ed330d891f244544f` | METAL | `efb878f3240262ed11949ef5a635779d68a6915a9a26f0ef73413fd72197f09a` |
| 12 | OPTIX | `2871e3eb67ed9d52fefa50137b3c8ce8e146ca4ea214eb22397ed94593b26fe5` | OPTIX | `f99e971af95718652896e48a89ee38c53eacad998e99cedbf58f3fc2ba163376` |
| 13 | OPTIX | `0672b695f55f23fd025dfcc7ba680fbe0a0a6e0eb0da07e117618f06f4e02062` | METAL | `5a456cb11d551cfb3ac3649d39291b4c3e32f2cdb68a4a9d202e20f43879c74c` |
| 14 | METAL | `4f77b5ab9ccd4388a2cd3e3ae679801a01565c027d3c3b1e436337dc74a3d6ae` | OPTIX | `f3dc9a78e900a972b4b4f20a87c0116a0f7e6c069df9793c4538e71d5713a980` |
| 15 | OPTIX | `e268cf9b650a803d3abfecdb18ca0bc9e4b816a4e681467db63724382b326c2e` | METAL | `247c41aca2220b00440ba62764acf9f93711c2b1de81d26a00e0a9687ab3b238` |
| 16 | METAL | `4fa2d7c4877794c4162dfe3aaa82c04f2b98d33f7b9c85432af89b1fbe00e6c4` | OPTIX | `732cb9533ca2b4fbf1e4d3e56f2a06a8c71e83a4efe4f0870cfb3186b31ccac1` |
| 17 | OPTIX | `a720ece758ad5baa77c36eea8fae1deb6b3ff68aae52feb587cd6a6888d309c7` | METAL | `8def19c1d4c53fab6c6ce35520eccbfa2f47f8dc0ce34ecf436c7bc0b47614fb` |
| 18 | METAL | `4ae722b6705319887834b5536cd1e5e8d1bcd90c9449cc966bd069222b16a42f` | OPTIX | `8522f76f142b52920ce6e446ecda28515fd8cb5e55258d24067e503ebec4df8c` |
| 19 | OPTIX | `37b44c70c68c8a2d3a4a95e3ab73071e90694d6aedaf428a5bc7d1de9efd6ef9` | METAL | `9fba557d60a8557a6154753c096d842811b69404582ad4fa0c14b827d445e3a8` |
| 20 | METAL | `c9ec01e24244315c198a9e3089aa9a8ff4bcdc9bcf85fc59422039bd8237f508` | OPTIX | `abdde9ad5167ebf02ac404f305e8dd5d8b7893ae1d569c382079c699ec5852a5` |
| 21 | OPTIX | `461a04ab3d68af83a511c4d319dac40802fc55fc74d50b38fbe4ce96387d4bfb` | METAL | `676dcc04dc0a2907f8db22aa8b17808710e2ba702c58df3ddf05f2868fdf7142` |
| 22 | METAL | `e89d7ba6ab7b0493f55b6ed05228aad75d2b88f3cfbcc45a4cf56ebe6af24c99` | OPTIX | `f2e847dba120880ef21142534ec8fb05480558bd0e0f9b07f5d0b2529a5b2fec` |
| 23 | OPTIX | `e0df4be0cb29a9213f048b4acc581bc1225f6975a5d792a151ebc2dbdc6c21c6` | OPTIX | `b5c20d9842fbea77174350e735307bfbc9c4bbab26a61b418715f1e04812f572` |
| 24 | METAL | `63fbb4e1947250e538dbaa80348cc7f90d49dc30a80ad44bc9a52ed61bf67295` | METAL | `9da6c3bfa860ff847aea104275daf5b10316317b3358f9a30f973a3fc76643d1` |
| 25 | OPTIX | `49d543166a116e209799a4164f9259e6790d3f99529fb6c7eb6b84a63bd886ba` | METAL | `df9e2b3eb967eee1d6a69e260b39db1a1bc719a0df86caa824108c2d7d61bfd0` |
| 26 | METAL | `ae1121655b2663771ba0adafea066351c1b8081aa04e2de42fa9bc00139df453` | OPTIX | `e1b32b90c0a1bc6baaba660a1cc87d5c6cd8752adc49e39d07600cccb2c3eb06` |
| 27 | OPTIX | `f61770cbf86005dee1c05821d4cebeb013ed1cc16c3343bff61429a6d4fc1fca` | METAL | `3fabad460565ea0ba9e4a6166fb3520cd0d100f37c86d079f76a294e40940766` |
| 28 | METAL | `891a7b9da30b65bb9d9e626990702c990899a3897ce03f1ae0e3c1eae8952273` | OPTIX | `bf124b2d1f6b2e31c14fd0c3f7514f23703d04c05caaf45036a90aa79d6fea62` |
| 29 | OPTIX | `442cca51f727f32efba5e49d684468448409081de3c58701716cafb1a13b34b0` | METAL | `1c5298d31adcf8e3cfb5fbe8bc972188395b228d80bd327423edc1a88c92b23e` |
| 30 | METAL | `df117741b95167d0f437c99c65de6d4e608008787bc2266f934a65aeed7fa9bf` | OPTIX | `e8e32fca6c1f9b5f1c952eca5200df4f0edc5bee81f916f0d27ba36a40d55c4f` |
| 31 | OPTIX | `3625889ee3cc1429480a544d28ee0a879b20608ed06a795536bf1a1046110ea1` | METAL | `685735c33078df8b4fa7447004184cda707e8e4db7d14a3def76906cd9e96550` |
| 32 | METAL | `e21a36cc74685598b357e34314aaca5a505d35c27a1e368e23a4d7f983a0d77f` | OPTIX | `0978d46abda648d994874a7e203b760e776add53a35fad3eadcdcdf92f1c1da2` |
| 33 | OPTIX | `905150ddc26c050b693c99bc67670da8e0e166932b8b8e92688c2edb427676bd` | METAL | `788ea2302ce480b1ccd48c08a86370c4ee383de82b96b5d8af8fbb1d3788db0c` |
| 34 | OPTIX | `dc760d49416f7e5114134b78687db18fb2a9459b5cb013b95e72861cb746a486` | OPTIX | `b42177dde1ae2c81d6de99a419e249a58b366cc9ca6b7ba6b342e98db6e2e38a` |
| 35 | METAL | `d4cf83d349cbcb9b4e021543ecdf5e2bbc1008cd4b93853b1fabc7a2a0e9f1b6` | METAL | `63d896c2c2b49ae7ba14aad2346c8c8a686bf7f0224e4d5bc03af7ad27f3f5ca` |
| 36 | OPTIX | `36bf3aa9cb118a07e4b4546c9f59ae22877e53e8294acb33eac658b2b671efbb` | METAL | `32956777931b1935b3476d99523324929009fed86dc5bef6d1e8bfa20a99807c` |

</details>

## Containment checks

**Linux.** The workspace runner itself uses bubblewrap. On this host the
kernel denies another user namespace inside that runner. An independent
`bwrap --unshare-user` probe reproduced the denial. Under the outer sandbox
the integration test checks that the launcher refuses to produce a command
or output. Running the **same test executable directly on Linux** exercised
the positive branch: real contained Cycles CPU sequence and tile pixels
matched the home lane, and a scene with an external image was refused.
In both environments a bare `ba-daemon --render-child` was refused even with
a well-formed factory probe. Direct `cargo test --release --locked -p ba-farm
--lib -- --nocapture` passed 113 tests, including live containment and
process-tree teardown (no sandbox skips). The sole ignored test is the
sentinel that runs inside the containment test. The release build passed all
12 real iroh loopback tests and `tools/farm-smoke.sh … --stress`: two 24/24
sequences (16 home and 4 on each of two workers), a 12-cell sheet, home
MP4/AAC, priority, one retry after SIGKILL, resume, cancel and revoke.

**Linux AMD HIP.** On a Radeon RX 6900 XT (gfx1030), ROCm 7.2.4 and
Mesa RADV in a rootless Debian 12 container, the production launcher ran
the contained factory probe and six 256×144 Cycles frames. Home verified
three local and three worker frames with no retries. This is a one-card
loopback check, not a throughput or cross-machine comparison. To repeat
on an idle single-GPU worker:

```sh
cargo build --locked -p ba-daemon
BAKU_GPU=1 cargo test --locked -p ba-daemon --lib farm::physical::serialized_hip_sequence -- --ignored --exact --nocapture
```

KFD used a dynamic device number (`239:0`), not the misc major. HIP
needed the KFD topology and libdrm's render-node directory. With only
the Radeon Vulkan driver enabled, Blender also needed the PCI subsystem
link, uevent and PCI IDs. No whole PCI subtree or primary card was mounted.
The syscall filter stayed in place: a separate probe received `EPERM` from
`kcmp` and still allocated GPU memory.

**Apple M4 Max.** The standard release binary and macOS user Keychain
completed pairing. On macOS 27.2.1 the kernel's effective Seatbelt
permissions were checked inside the child. In both CPU and Metal profiles
the test process could read the input, write its own output and could not
change the input, access a sibling directly or through relative/absolute
symlinks, link it, start another executable, bind TCP or connect to a
listening test endpoint. A real CPU sequence frame and sheet tile matched
home pixels. The native Metal reference and the cross-machine runs passed.
Revoke released the trial endpoints; the M4 had no remaining Baku processes.

The initial Metal probe exposed a crash in the system binary archive compiler
when its normal cache was outside the allowed tree. The verified profile
uses `CYCLES_METAL_DISABLE_BINARY_ARCHIVES=1` inside the child. It grants
neither the system-wide user cache nor file extensions to other processes.
An inherited control pipe fences parent loss. The warm process may move
from its local factory probe to one sealed input and one immutable recipe;
it retires at offer release, disconnect, cancellation or local pressure.

```sh
cargo +stable clippy --locked --workspace --all-targets --features farm -- -D warnings
cargo test --release --locked -p ba-farm --lib sandbox::macos::tests::seatbelt_denies
cargo test --release --locked -p ba-daemon --test farm_child
BAKU_GPU=1 cargo test --release --locked -p ba-daemon --test farm_child contained_metal_reference -- --ignored --exact
```

The Apple workspace lint used Rust 1.100.1. The device test needs a free
GPU; the ordinary suite leaves it ignored. The extended retained-process
test passed in **159.55 s** on the M4. It checked the 64×64 warm probe,
replaced the placeholder with a freshly sealed scene, validated two 128×72
frame receipts through the same pipe, then closed the parent end. The child
exited with the expected parent-loss status (125) within the 5 s deadline.
The native `ba-farm` library suite passed 93 tests. Its two ignored entries
are the child-only sentinel (run through the Seatbelt test) and a manual
login-Keychain write test.

The Mac release-profile binaries used local ad hoc signatures. After a
rebuild, reading the old trial identity stalled; that read was stopped.
A separate test root created a fresh Keychain item and reopened the same
public ID, then completed the post-rebase trial. Cross-build access to the
previous ad hoc binary's item was not verified.

**Windows 11 Pro.** Build 26300 x64, Rust 1.100.1 MSVC, Intel UHD
Graphics. The installed 0.6.0 runtime had the same OCIO hash as the
Linux and Apple machines. The Windows CLI passed 27 library tests and
eight worker-command tests, including the private-stdin invitation path.
The certified Windows lane is Cycles CPU.

On the clean `e74cb47` checkout, **142 native tests passed**: 90 farm
unit tests, 12 QUIC loopbacks, 37 daemon unit tests and all three
`farm_child` integration tests. The two ignored entries are child-only
sentinels invoked by the native tests. Strict MSVC Clippy passed for the
same targets. The application linked against the installed 0.6.0
`baku.dll` using a local import library made from its 103 shim exports.

The renderer starts suspended in a zero-capability AppContainer, using
a restricted LUA token and a unique package SID. Windows puts it in the
kill-on-close Job Object at process creation. The tests checked the actual
token, low integrity, job membership, memory/CPU/process limits, permitted
handles and environment, read-only input and runtime, own output, denied
sibling access, denied loopback network and an inaccessible parent-only
named object. A child and a live grandchild were reaped both by explicit
termination and by dropping the only Job Object handle. The pairing
loopbacks exercised user-scoped DPAPI, including reopening an identity.

The first real renderer exited before `main` with `0xc0000142`. In service
session 0 the Blender DLL's dependency on USER32 needed a window station.
The launcher now supplies a private noninteractive station and desktop per
job. The renderer verifies their names against its package SID. No grant
is added to the service's or user's desktop. The contained factory probe
then passed, followed by the sealed CPU sequence frame and sheet tile:
both matched the home lane's canonical PNGs. A desktop process without
containment refused the same probe. The trial scratch tree was empty after
the tests. These checks do not certify Windows GPU drivers.

```sh
cargo test --locked -p ba-daemon -p ba-farm --lib --test loopback --test farm_child
cargo clippy --locked -p ba-daemon -p ba-farm --lib --test loopback --test farm_child -- -D warnings
```

## Final gates after v0.6.1

Linux ran the unmodified `pr-gate.sh` on clean code revision `e74cb47`,
rebased onto `origin/dev` at `b73dda8`. It used the matched `pr163`
library, isolated home and the team's shared locks. The runner returned
`GATES_RC=0` and `GATE4_RC=0`. Both pass records use gate key
`k1-31634143882589916b0621e3606d72a302483e0f`.

| Check | Result |
|---|---|
| Workspace and Tear formatting, strict Clippy, old-name check | Pass |
| Workspace suite | 1,336 passed, 0 failed, 43 ignored |
| Tear test binaries (includes the farm model) | 85 passed, 0 failed |
| Tear daemon models | 8/8 passed |
| Gate 4, including the physical OptiX sequence | 37/37 passed |
| Tear `render_gpu` | 5/5 trials, 80 steps |

Strict Clippy also passed with explicit farm, with farm disabled and
for `x86_64-pc-windows-gnu` (workspace plus both new Tear targets).
The Linux GPU checks used the gate's two-token reservation; the separate
live LAN checks used `team-gpu.sh 1`.

## Tear verification

The isolated Linux run of `cargo test --manifest-path tear/Cargo.toml --locked`
passed **85 tests across 15 binaries**, with no failures or ignored tests.
This includes eight farm property functions covering P-FARM-1 through 9
and four model tests covering M-FARM-1 through 4. See the
[property catalogue](tear/PROPERTIES.md) for the replay commands.

The model uses the real home broker with three controlled peers and two
session generations. It checks every delivered scene, every live lease
and each canonical PNG against a separate frame ledger. Silence advances a
logical lease period with heartbeats for the surviving lanes. An explicit
disconnect fences the attempt immediately. The SIGKILL test
kills a child only after a pipe acknowledgement identifying the exact
pending frame. Its surviving worker's receipt stays committed; exactly
one unfinished frame retries. Other traces cover a worker completing
another worker's lost frame and a cancelled job alongside a live one.

Repeated foreground yields originally exhausted the last retry on a remote
lane (`attempt limit exceeded`). The fixed trace now drains through home.
The scheduler also stops a multi-frame worker slice before a frame reserved
for that last attempt. The ordinary daemon dependency graph includes no
`ba-farm/test-hooks`; real QUIC and native containment run separately.

## Rebase through #187

The change was rebased again onto `b73dda8e34f7756368a76840b7d2da8c32cbad3f`
(#186 and #187). The reviewed code revision is
`e74cb4724d4fafbaf9da6fe1e88b93fb40f98644`. With the new base's contact-sheet
alpha option, a three-node CPU smoke run passed twice at 24/24 frames with
MP4/AAC. The 12-tile Cycles sheet used `film_transparent=true`, `alpha:true`
and `label_position:"none"`. FFprobe reported RGBA and FFmpeg's decoded
alpha plane contained 326,872 fully transparent and 122,232 fully opaque
pixels. Foreground priority, SIGKILL (24/24, one retry), resume, cancellation
and revocation also passed. The full locked Tear run repeated at 85/85.

## Post-rebase MCP comparison

After #187, the fresh `b73dda8` baseline and the default `e74cb47` build
both returned **49,956 bytes** (SHA-256
`56fa4fa161e648bd245c18bee86e418830c3c5ffe1fa8208b037634b737fdad1`).
The Rust harness compared bytes directly, not just hashes. **Zero additional
tools or tokens.** Disabling the farm also matched the new base's normal
CLI/daemon dependency set (138 distinct package/version pairs).

The 0.6.1 changes included their own edits to the tool descriptions. The
earlier Rust `tools/farm-idle.rs` comparison used real `tools/list` replies from
`v0.6.1` at `6f66abc` against the default feature build at `20f56f2`.
Both responses were **49,566 bytes**, byte-for-byte identical (SHA-256
`eb99caf2b8c241810f5076527041f5815c32be0618d58fb11b861c37176154bc`).
That is zero new MCP tools and zero additional tool-list tokens. The
earlier measurements in [VALIDATION.md](VALIDATION.md) used a different base.
With farm disabled, the CLI and daemon's combined normal dependency set
matched that base exactly (136 distinct package/version pairs). The default
CLI still has no iroh, Tokio or rustls dependency.

## Earlier LAN measurement at the v0.6.1 base

<details>
<summary>Original pairing, commands, RTT samples, raw status and all 72 frame checksums</summary>

Two live runs on **14 December 2026 (CET)**. Linux (RTX 5090, OptiX) hosted the
`crossmetal` session. The Apple M4 Max (macOS 27.2.1, Metal) pulled work over
direct iroh QUIC, ALPN `baku/render/1`. Both operators explicitly selected
`mixed: true`; relay and mDNS were both disabled. No shared filesystem. Both
invocations returned `device: "MIXED"` and the mixed-preview warning. The
temporary trial grants were revoked on both machines.

## Exact test setup

* Same source on both endpoints: `e2ec308a3edfaba036c49692ade88c81b0b56c5c`,
  based on `origin/dev` `6f66abc372071d192bc8875b97ec1c2caf73a1df` (the
  published `v0.6.1` tag, including #179 and #184). The native 0.6.0
  Blender 5.3 runtime on each machine
  reported the current shim patch SHA-256
  `76f0ff8cf1d04bea81b08253a872a53c88c5a5c76db5e0cf8a86b573130988df`.
  OCIO config SHA-256:
  `066a440ed1c02551fa3cacbb3af5d22d2efde7e4da5f2c14dffcca00c47751a0`.
* Clean release builds, Linux Rust 1.100.1 and Apple arm64 Rust 1.99.1.
  Separate private runtime, config, state, scratch and admission prefixes;
  `tasks=false`. The M4 had no running ba-daemon. The M5 had existing
  sessions, so it was left available to its owner.
* Home: `ba --session crossmetal worker host <worker-id>`. The signed,
  single-use, ID-bound line reached `ba worker join -` on the M4 via
  private stdin. No permanent service was installed for the test roots.
* The local author made a camera, animated blue cube and point light.
  Cycles GPU, 256 samples, adaptive sampling and denoising off, Standard
  view, 24 fps. One team GPU token held for Linux. The same logical
  document was rendered twice, each with **one** foreground command:

```sh
ba --session crossmetal render.sequence --json '{
  "frame_start":1,"frame_end":36,"frame_step":1,"chunk_size":1,
  "device":"GPU","width":1280,"height":720,"samples":256,
  "out_dir":"<private output for this pass>","detail":true
}'
```

## Measurements

| Pass | Selected path | Ready RTT | In-flight RTT | Verified | OptiX | Metal | Retries | Sent input | CAS hits | Return bytes | Command ms |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| cold | direct | 2,448 µs | 6,079 µs | 36/36 | 28 | 8 | 0 | 473,000 | 0 | 751,682 | 24,977.16 |
| warm | direct | 7,619 µs | 59,033 µs | 36/36 | 27 | 9 | 0 | 33,818 | 439,182 | 845,515 | 28,745.9 |

RTTs are the selected iroh path's live RTT estimates sampled at readiness and
during simultaneous leases. Both reported zero relay bytes. The warm pass
sent **92.85% less input**. CAS hit bytes are verified BLAKE3 leaves;
descriptor traffic is still charged as input. Command time excludes the
worker's readiness probe. The M4's separate contained factory-scene Metal
test took 265.19 seconds cold. The worker compiled without borrowing an
account-wide binary archive; a warm process served only one sealed offer.
Rearming between these jobs took roughly 167 seconds. These are correctness
and concurrency measurements, not a two-GPU throughput claim.

### Concurrency and parity

Every mixed job compared the same first frame on both backends before
accepting any production Metal lease. In each case the rounded-up mean
absolute sample difference was **0.001** and maximum **2** on the 0–255
scale (bounds 2 and 32). The comparison never counted as a public frame.
All 72 final PNGs independently matched their canonical journal SHA-256.
A separate RGBA8 decode across the two full sequences found 1,212 differing
samples out of 132,710,400; max 5, mean absolute error 0.000009720. A
transport checksum is not a promise of bitwise inter-device parity.

The home actor bracketed its local unit calls and the M4 child bracketed
native rendering through closed output. Times below are Unix microseconds.
Six concurrent clock observations bounded M4 minus Linux to
[-536703, +541504] µs at measurement time, allowing for the full machine-tool
round trips and 2 ms rounding margin. The overlaps below use the intersection
even at the extremes of that measured offset, assuming stable clocks.

| Pass | OptiX frame | OptiX interval | Metal frame | Metal interval | Conservative overlap |
|---|---:|---|---:|---|---:|
| cold | 26 | 1797205615304928–1797205615631626 | 24 | 1797205614393157–1797205616147873 | 301,441 µs |
| warm | 9 | 1797205794310699–1797205794799577 | 7 | 1797205793362447–1797205795352578 | 488,878 µs |

### Live `ba status` samples

The public IDs below are shortened. Only the active job is shown, with
per-frame provenance moved to the verification table.

**cold**

```json
{
  "farm": {
    "age_ms": 1015,
    "epoch": 3,
    "jobs": [
      {
        "cache_hit_bytes": 0,
        "calibration": [
          {
            "accepted": true,
            "device": "METAL",
            "frame": 1,
            "mae_milli": 1,
            "max": 2
          }
        ],
        "cycles": "OPTIX",
        "eta_s": 1,
        "home_frames": 26,
        "in_flight": 2,
        "input_bytes_sent": 473000,
        "job": null,
        "lanes": [
          {
            "id": "45a21ce406",
            "verified": 7
          }
        ],
        "output_bytes": 658982,
        "relay_bytes": 0,
        "retries": 0,
        "session": "crossmetal",
        "stage": "render",
        "total": 36,
        "verified": 33
      }
    ],
    "role": "home",
    "stale": false,
    "workers": [
      {
        "cycles": "OPTIX",
        "id": "home",
        "leased": [
          35
        ],
        "state": "rendering"
      },
      {
        "cache_hit_bytes": 0,
        "cycles": "METAL",
        "id": "45a21ce406",
        "input_bytes_sent": 473000,
        "leased": [
          33
        ],
        "path": "direct",
        "reason": null,
        "rtt_ms": 6,
        "rtt_us": 6079,
        "state": "rendering"
      }
    ]
  }
}
```

**warm**

```json
{
  "farm": {
    "age_ms": 1654,
    "epoch": 3,
    "jobs": [
      {
        "cache_hit_bytes": 439182,
        "calibration": [
          {
            "accepted": true,
            "device": "METAL",
            "frame": 1,
            "mae_milli": 1,
            "max": 2
          }
        ],
        "cycles": "OPTIX",
        "eta_s": 2,
        "home_frames": 26,
        "in_flight": 2,
        "input_bytes_sent": 33818,
        "job": null,
        "lanes": [
          {
            "id": "45a21ce406",
            "verified": 7
          }
        ],
        "output_bytes": 659330,
        "relay_bytes": 0,
        "retries": 0,
        "session": "crossmetal",
        "stage": "render",
        "total": 36,
        "verified": 33
      }
    ],
    "role": "home",
    "stale": false,
    "workers": [
      {
        "cycles": "OPTIX",
        "id": "home",
        "leased": [
          35
        ],
        "state": "rendering"
      },
      {
        "cache_hit_bytes": 439182,
        "cycles": "METAL",
        "id": "45a21ce406",
        "input_bytes_sent": 506818,
        "leased": [
          33
        ],
        "path": "direct",
        "reason": null,
        "rtt_ms": 59,
        "rtt_us": 59033,
        "state": "rendering"
      }
    ]
  }
}
```

**Metal worker after run two.** The remote counters span both runs:
473,000 + 33,818 = 506,818 input bytes. The 19 entries in `timings`
(two sentinel comparisons and 17 production renders) are omitted below;
the overlap table uses the original entries. This snapshot also exposed
an old frame number in `leased` after the worker had begun rearming.
The subsequent status fix clears released frames before warm-up and
samples the selected path once for both RTT units on each peer.

```json
{
  "farm": {
    "age_ms": 397,
    "epoch": 3,
    "jobs": [],
    "role": "worker",
    "stale": false,
    "workers": [
      {
        "cache_hit_bytes": 439182,
        "cycles": "METAL",
        "id": "45a21ce406",
        "input_bytes_sent": 506818,
        "leased": [
          36
        ],
        "path": "direct",
        "reason": null,
        "rtt_ms": 16,
        "state": "warming"
      }
    ]
  }
}
```

### Published PNG SHA-256

| Frame | Cold backend | Cold SHA-256 | Warm backend | Warm SHA-256 |
|---:|---|---|---|---|
| 1 | OPTIX | `ef64d0a03affb103134bec0f04d2566ce6603b1d890921483bae7c0f3608ce91` | OPTIX | `26e14908fd1220b17dcaf6650e545e1d50dadd7553afdbd1a747fa3f9de9687f` |
| 2 | OPTIX | `10ce2a46449744cb413c9f898cd061244ec1a580342e22a520f221183cb805c9` | OPTIX | `abefcdeb46f068da735b61cba5e23ec883e447f054b45fe5e2286251891c68cd` |
| 3 | OPTIX | `a094869d1c7187615fefefd1787e2f45c721c8ef77c2e560c78d74d358577bff` | OPTIX | `432dc4c6038fb38403192b17181ed6e19b06d25419efee372f16e2207c1d3190` |
| 4 | OPTIX | `0dc4972d8dc24e4c181629501874b1e3e6bdb1de828bd27e873f193c7876dea5` | OPTIX | `d6777b3cb1dc92e7a0db45d09fbea6f2f70a8140be9926d2c25aaf790a55fdef` |
| 5 | OPTIX | `1b0787aa6c2a191e6cc60a076d0154faf36d059b15df13ec90d6c5795ef6902e` | OPTIX | `0d0bc9a05f1b491ed655f5b1329bafd41103bf6039dcb417777eeefe115b6b86` |
| 6 | METAL | `05e9d13124045460bf96b29ec5b7470b24068fc31fed863209ce7ff5243366a5` | OPTIX | `6e006f55fab656b583c9abb0614e52f5744af11a306d68086fb4e70ecbe7e67c` |
| 7 | OPTIX | `03fd7746ce90e0e2aeecdb30f280661456763e55f86170b4513b4051cbabf542` | METAL | `0e06978f4a495ca4408e80a9019c86a152f7e380d07be23c79740db1a69bfa0f` |
| 8 | OPTIX | `07ddc367f8ef87c6929f67cac54f2bfc60c4597f2f8de2003715793c43ca387b` | OPTIX | `72478d664dcaed734e3b4d36c8a55a200056a9ef80eccdd6a8fc1be92b0cb4b8` |
| 9 | METAL | `6aefb207bd49780c723ae282cdc0096b7cba3712b020fd35fb8bccf83a961b35` | OPTIX | `09437bd168030667f110181944fb2b8e399fc8d0dda81256f243a8ffff9f9b48` |
| 10 | OPTIX | `1ab33ad4548790fdae5a3ae23d40e015224d754215bfb0fbfe168854bd6d66ec` | OPTIX | `8fce996383202e31e95cef89b7d683c2e5c4e1017c547c2ad635726aa23f533a` |
| 11 | OPTIX | `27417d777438ba4b1ccec1c9ecf0dba960b9e1485fc73fa6867c5b1bbffc9543` | METAL | `f04bffa986e1e7ba712a363456c8d252f4223c573f97411cfac9553addd49de9` |
| 12 | METAL | `baad86ff9e74f96a063423bf01992859fdc95f9a1e1c48c1a1c297ba9cf45db1` | OPTIX | `8d978ee1dda74ad046a5a3a1620a7d89f79261e9fc0ec121f3080e0b8ca8fe0f` |
| 13 | OPTIX | `70d7d158e3fe45a0889b24346ac36ac558a45cf51ba1203617349a786ff44d72` | OPTIX | `76da04f93c6bf06f2b954bdf2b4a59a9f694b30c326fd32cb14cd87695cf9c63` |
| 14 | OPTIX | `6ccc79a09e4edeffbecfd7963d926f908c698be29c8f82d19bffee8de47bd3ed` | OPTIX | `23e124b3f1f67917e0df5f77f1ece30a4e96d8e1526070787b32c4c72795882a` |
| 15 | OPTIX | `6a4555feb74f15cadfd630736ab9a99fac3d0ddba4f29f341c75ce616a9d0041` | OPTIX | `e3d668213a54eab4506dc3a7ff3e9c75b9c9f8b7bc19a9c73e19838fe18c71e1` |
| 16 | METAL | `7e9029178ff51e7d86a6b3a85a70e46bd28c03bdee378bc1d85a84a0422fbe54` | METAL | `eda5a3c01222c4444a5dea69da28fe7cf8e8346b59e03e9399478bf27850be6a` |
| 17 | OPTIX | `38bcb1cfcb971019fc9fb079a2ed6a3eeb0f53f347afab0b2a62eec698d61d75` | OPTIX | `6ee2b56cdf778ad1902052b4d4b4732ad9743cd90ebf62a4cb24f44aff6b2799` |
| 18 | OPTIX | `b8971630cb006e24451c014b75d7fc7c05d20b9e1aed87d3fad12f38f427ea12` | OPTIX | `f4cc78df81857664882e5320cbb8e77dcdbf402440b3b20a987ef5ca2297470b` |
| 19 | OPTIX | `331ebcb7b574e9a0df9b653a964ebd063d448c7f699d05fbe917f8590e4c15fd` | OPTIX | `0a960109fae1795454e75c5be0e0bffefa0c126c1dc8837506346557c32ae05d` |
| 20 | METAL | `41015b4b8811dfc46fca81b6fc95b2e7a797e3541ed612a73a05e3b4d471bd93` | METAL | `bd7cc845a6bd45b914e1be196c4472ad2ec4dc5711ba57ff7d723f7929e64c46` |
| 21 | OPTIX | `a8878246957679aa62f71204ff41023f3601ef96ab341926c58e143c39731ae7` | OPTIX | `98b5682f0c49c38bcf7782781b2cebd1250bbdc6c066afc604536d60fdb07e3b` |
| 22 | OPTIX | `a1bb28bf1658f5d411022d19615b7539e4b960dd82778019da00004cc32e2fb3` | OPTIX | `828e20be737b0348fa1b4bfb14d7432b44753882a0111ca21ecc80dad70c97a7` |
| 23 | OPTIX | `8b4cd0c09193a456f292a32c7f2598aa04ec3ae854c87aa3e35d90be552cf7d5` | METAL | `8f6aa4688f7dc55ec3b87c700677a3af709bf562a1ccd0a00b5632e08fb290c9` |
| 24 | METAL | `b25356244d08c43947eadcf498c577ce66d5b1f38376b15d21a99c0734ebfc38` | OPTIX | `29469582cd877ca254693fd1258bdeef0ff9a4d4c50f8da11d900aaf279d9b8b` |
| 25 | OPTIX | `a19b0e97379f5050059d8a20e3bc3ed0312cc4a1eb468ad3839b9a9841c08f74` | OPTIX | `09138cbeaba9fb2136363934fb0336d39b54d472201d2ffe8ca79bd8dabb6f3e` |
| 26 | OPTIX | `899516368056ac5247bb739b252a2360677661bb7834989b924abc685a25840b` | METAL | `1b492b5de3d45ba5fdc9a5dc973d9c6e7b81e641206fc452aa899338a30a6c27` |
| 27 | OPTIX | `662474efc4cd85d3f134fe7c600e0eb425ae15e693edcccbcf3c0f5adbe8f961` | OPTIX | `8be79826dfab820f7078d4947aa2e0d6412cb515522b52cadf9c8b7268cbc877` |
| 28 | METAL | `aa989ce9d87f298ddb364654ae6419100a0122a58599dc6a0b625c91981d0df0` | OPTIX | `c3940b16251df9c3ac190711c0a826dc15cc2683dbbef3c9456fcdd4d143ba6a` |
| 29 | OPTIX | `dc1065f52fe8b44846e90acef45b88a451049967dd7c17173fd0b7d268ea039f` | METAL | `5114bf1b8ad671d48d6ead573faacb71a416c378708f184f57d74d58de29fa74` |
| 30 | OPTIX | `0a5176628fef17e9fe3405a00c8aba0b84fa10e85cb2efb63ea7f586fe50f6cf` | OPTIX | `78fdf357949bfb39d5b376b9b9d69f7c81a68fcc441879f193160e928a88c087` |
| 31 | OPTIX | `1c83fc53912c3791f394c03b1eee2983707ba4682483107e948da21d6b370917` | OPTIX | `aa789c265120460333bcd221ceadfa2db130a8b258268d9e91287708334992d5` |
| 32 | OPTIX | `d891054606f14bd4b8df106354e1390743f24694160d646b18239d1daeb8ad87` | OPTIX | `f3500df870c03a81d25b5125ffc55be20cc2fb28fd682f4213ca6f6ed45c3376` |
| 33 | METAL | `764d732bcf8774a3e6db898656cbfcbd67e7f3dec894f73516fa8dd095c5b172` | METAL | `aa6977c1748a25e3f054903122339a2fa0ee4b956f0ac6dc97f1bce91b4ace90` |
| 34 | OPTIX | `f303de4e3f2ae59f0b5baa03438a101182f44ce0c91fd84f781c4c33d06101ae` | OPTIX | `128376dc4352dab59a3242fa1c6b5abd5e8a8c601e728909ea1ab113386243a2` |
| 35 | OPTIX | `af7cc6c142a1d9c802da3abf8c3773adb199e7050c800983a942265f4a60a6d4` | OPTIX | `51d3f15aa8e38b5666b1a5aae215af46d871b75cccc9679c7689dcdebab9ce98` |
| 36 | OPTIX | `4a723c80f0495ac2ab77aa76e0b8f973ea23a111351744a642ae8ea54a74c17b` | METAL | `b001eccb785233ef1c8c9393726a28695cb09e80ed4d07c7ee78b67303a0138b` |

</details>
