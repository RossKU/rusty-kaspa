# 128-bit proven Stwo proof, verified in one Kaspa transaction

This package generates a Stwo recursion proof with at least 128 proven bits over the M31^6 secure field. It then verifies that proof in **one** Kaspa transaction using the unchanged `stwo-vector-opcodes` branch of rusty-kaspa.

Everything is driven by three scripts: `setup.sh`, then `run_128.sh`, then `verify_128.sh`. Run them in this order, from the package directory.

## What is proven

- **Layer 0 (base):** a stwo-circuits circuit proves `blake2s^4(MSG)` for a fixed 32-byte message.
  - Config: `b5q47f4p30` (blowup 2^5, 47 queries, fold step 4, 30-bit query pow), circuit size 2^18.
- **Layer 1 (final):** a circuit that verifies the layer-0 proof inside the circuit (circuit size 2^20).
  - Config: `b7q24f4p47` plus per-round pow `RPOW=0,8` (oods 0 bits, FRI batching 8 bits, folds 0). That is blowup 2^7, 24 queries, fold step 4, 47-bit query pow.
- **Kaspa:** a single transaction verifies the final proof. This is the transcript, the composition check at the OODS point, all 24 queries with their Merkle paths and FRI folds, and every pow nonce.
- **Field:** both layers use M31^6 = CM31[y]/(y^3 - 5).

Proven bits come from `tools/soundness.py`, which implements the S-two whitepaper round-by-round bounds in the Johnson regime:

| | proven bits |
|---|---|
| final layer (L20 b7 q24, query pow 47, batch pow 8) | **128.13** (limited by the query round) |
| base layer (L18 b5 q47, query pow 30) | 136.73 |
| chain, union bound over both layers | **128.12** |

The final-layer number is reproduced by:

```
python3 tools/soundness.py -L 20 -b 7 -q 24 --pow 47 --interaction-pow 0 --round-pow 0,0,8 --degree 6 --pow-rule m31_6
```

Notes on the per-round pow:
- `--round-pow` is comp,oods,batch.
- No composition-round pow is used. The composition round already has 168.8 bits without grinding, and `--round-pow 3,0,8` gives the same 128.13.
- The FRI batching round does need grinding: without it, the proof has 126.7 bits. 5 bits are enough; 8 are used.

Expected Kaspa cost of this proof (model, calibrated on smaller measured M31^6 proofs):

| quantity | value | limit |
|---|---|---|
| tx bytes | 240,841 (measured) | |
| charged compute | 482,911 (measured) | 500,000 |
| transient | 963,364 (measured) | 1,000,000 |

Measured with this configuration: tx 240,841 bytes, charged compute 482,911, transient 963,364 (covenant form). See "Pass criteria".

## Requirements

- **System:** Linux x86_64, such as Ubuntu 22.04 or 24.04. Other distributions work with the equivalent packages.
- **Packages:**
  ```
  sudo apt install build-essential git python3 clang pkg-config protobuf-compiler \
                   ocl-icd-opencl-dev opencl-headers clinfo time
  ```
- **Rust:** install via rustup (https://rustup.rs). `setup.sh` installs two toolchains:
  - `nightly-2026-01-15`, which stwo and stwo-circuits pin in `rust-toolchain.toml`;
  - `1.95.0`, which the Kaspa crates require.
- **GPU (recommended):** AMD with ROCm OpenCL.
  - Install the ROCm OpenCL runtime, for example `sudo amdgpu-install --usecase=opencl` (`rocm-opencl-runtime`).
  - Add the user to the `render` and `video` groups, then log in again.
  - `clinfo -l` must list the GPU.
  - Any other OpenCL 1.2 device also works.
  - Without a GPU, the CPU grinder is used. It is much slower; see the runtimes below.
- **RAM and disk:** the final layer needs about 130-220 GB of memory. With less RAM, `run_128.sh` switches to disk-backed memory on its own (see "Memory").
  - With 256 GB of RAM or more: about 40 GB of free disk.
  - With less RAM: about 40 GB plus 240 GB of free disk, preferably on an NVMe SSD.

  | item | size |
  |---|---|
  | checkouts and cargo build directories (`work/`) | ~25-35 GB |
  | outputs (`out/`) | < 1 GB |
  | disk-backed prover memory (`out/alloc` or `SSD_DIR`) | ~240 GB checked, ~150-220 GB used |

## Commands

```bash
git clone --branch stwo-128-prover --single-branch https://github.com/RossKU/rusty-kaspa.git stwo-128
cd stwo-128
./setup.sh        # clone pinned sources, apply patches, build grinder + prover + Kaspa test
./run_128.sh      # prove the 2-layer chain, export out/final.json
./verify_128.sh   # proven bits + one-transaction and covenant verification + tamper checks
```

Run `run_128.sh` inside `tmux` or `screen`: it runs for hours.

### What `setup.sh` does

It clones four repositories at pinned commits into `work/`:

| repo | commit | patches applied |
|---|---|---|
| github.com/starkware-libs/stwo | `7b211edde786775016ef3eecb837a6240d8fe792` | `patches/stwo` |
| github.com/starkware-libs/stwo-cairo | `82f21252a68ec006d73e299f5bf1ce6d4db0ee78` | `patches/stwo-cairo` |
| github.com/starkware-libs/stwo-circuits | `4d8a7a062f7465f6244a7ab8ac40d515377fe6f8` | `patches/stwo-circuits` |
| github.com/RossKU/rusty-kaspa, branch `stwo-vector-opcodes` | `6bdd762ac148e4ba04244bf5fe5eee0cf24354cd` | none (used unchanged) |

What the patches add:
- **stwo:**
  - the M31^6 secure field (cargo feature `m31_6`);
  - pow up to 64 bits;
  - per-round pow before the OODS, FRI-batching and FRI-fold draws;
  - an external grinder hook (`STWO_GRIND_CMD`).
- **stwo-cairo:** secure-field deserialization for any extension degree.
- **stwo-circuits:**
  - a field-generic circuit stack, plus in-circuit per-round pow;
  - an 8-bit/4-bit XOR lookup in place of the 2^20 XOR table;
  - the `recursion-chain` prover, with checkpoints, a disk-backed allocator and the JSON exporter read by the Kaspa test.

It then builds:
- the grinder (`grinder/build/grind64` with OpenCL, and `grind64-cpu`);
- the prover (`work/target-prover/release/recursion-chain`);
- the Kaspa test binary.

It is safe to re-run.

### What `run_128.sh` does

1. **Grinder.**
   - Self-test on a known 22-bit vector (`nonce=4295582345`).
   - A 10-second rate measurement, written to `out/grind_rate.txt`. It prints the expected time for the 47-bit pow (2^46 hashes).
   - The OpenCL device is used when present; otherwise the CPU grinder.
2. **Memory and disk check.**
   - It estimates the final layer's memory need: 216 GB for b7.
   - If available RAM plus free swap is smaller, it enables disk-backed memory in `out/alloc`.
   - It refuses to start when the disk does not have the space (override with `FORCE=1`).
3. **Proving.**
   - Runs the prover; the log is in `out/chain.log`.
   - Every 30 s it logs memory and free disk to `out/logs/resources.log`.
   - It stops the prover if free disk falls below `MIN_FREE_GB` (default 5 GB).
   - Grinder progress goes to `out/logs/grind.log`, one line per minute: candidates searched, MH/s and expected total hours.
4. **Each layer.**
   - It is proved, verified with the native stwo verifier, and checkpointed in `out/proofs/`.
   - The final proof is exported to `out/final.json`, and a per-layer summary to `out/layers.json`.
   - The layer-0 proof is also verified by the in-circuit verifier: that is what layer 1 proves.
   - The final layer's 47-bit pow is above the 30-bit in-circuit gadget, so the final layer is checked natively here and by Kaspa in `verify_128.sh`.

### What `verify_128.sh` does

1. Prints the proven bits.
   - First `tools/soundness.py` on the config read from `out/final.json`.
   - Then `tools/bits.py` gives every layer and the chain, for two AIR shapes: the soundness.py default and the measured M31^6 circuit.
2. Runs the Kaspa test `onetx_measure` on `out/final.json`.
   - Settings: `STWO_PROOF_JSON`, `STWO_VECTOR=1 STWO_V2=1 STWO_V3=1`, `ONETX_KS=0,24`.
   - It builds the one-transaction script and runs it. It prints tx bytes, script units, charged compute and transient, plus FITS or OVER against the block limits.
   - It then flips bytes in the payload, context, setup and every pow nonce: interaction, query, and the batching-round nonce. Each tampered transaction must be rejected.
3. Runs the Kaspa test `onetx_covenant` with `STWO_PROOF_JSON` and `STWO_V2=1`. This is the covenant form: the proof is spent against a covenant output and binds a receipt output.
   - It is checked with three tampers plus a foreign receipt script.
   - The test loops over `v2=false` and `v2=true`. `STWO_V2=1` makes both iterations build the compact v2 setup script, so the `v2=false` line repeats the v2 transaction.
   - This is needed because the older setup form is about 165K compute larger and cannot fit one transaction at this proof size. The test rejects any transaction over the block limits.
4. Prints a `SUMMARY` block and `RESULT: PASS` or `RESULT: FAIL: <reasons>`. The full output is saved in `out/verify_report.txt`.

## Expected runtimes

| step | expected time |
|---|---|
| `setup.sh` | 20-60 min (mostly compiling) |
| base layer (L18 b5 q47) | 2-10 min; a 30-bit pow, seconds on a GPU |
| final layer, proving without the pow | 10-40 min with enough RAM; 30-120 min in disk mode (NVMe) |
| final layer, 47-bit query pow: AMD desktop GPU | about 1-10 h. `out/grind_rate.txt` gives the exact figure: 2^46 / rate. It is a random search, so the actual time varies around that figure (about 1/3 to 3x). |
| final layer, 47-bit query pow: CPU grinder | about 1-4 days on a 16-32 core CPU (rate also in `out/grind_rate.txt`) |
| `verify_128.sh` | 2-10 min, plus the Kaspa test build if `setup.sh` skipped it |

## Expected outputs and pass criteria

`out/chain.log` should contain, in order:

```
[L0] cfg=Cfg { b: 5, q: 47, f: 4, pow: 30 } L=18 ...
[L0] PROVE ...s round-pow nonces [] | ...
[L0] native stwo verify OK ...
[L0] in-circuit verifier accepts ...
[L1] cfg=Cfg { b: 7, q: 24, f: 4, pow: 47 } L=20 ...
[L1] PROVE ...s round-pow nonces [<one nonce>] | ...
[L1] native stwo verify OK ...
[L1] exported .../final.json.tmp ...
[L1] pow > 30 bits: in-circuit verification skipped (native stwo + Kaspa verify it)
done | ...
```

`verify_128.sh` must end with `RESULT: PASS`. That requires all of the following:

- **Proven bits:** at least 128 for the final layer and for the chain. Expected 128.13 and 128.12 under both shapes (`PROVEN BITS PASS`).
- **Fits one transaction:** on the `ONETX k= 24` line, result `Ok(())`, `FITS`, `compute` ≤ 500,000 and `transient` ≤ 1,000,000.
- **Tampers:** every `ONETX tamper ...` line shows `Err(...)`, and `test onetx_measure ... ok`. 12 lines are expected:
  - 6 positions in the payload, context and setup;
  - the interaction and query pow nonces, each at bytes 0 and 7;
  - the batching-round nonce at bytes 0 and 7.
- **Covenant:** both `COVENANT ...` lines are printed (identical, see above), every `COVENANT tamper` / `wrong receipt` line shows `Err`, and `test onetx_covenant ... ok`. The covenant transaction is the one-tx form plus about 137 bytes.

### Reference: the small pipeline test

The test config below took about 1 minute of proving with these scripts. It does not reach 128 bits.

```
OUT=out-small CHAIN=b1q3f1p10,b2q4f4p22 RPOW=0,8 STWO_GRIND_MIN_BITS=20 ./run_128.sh
OUT=out-small MIN_BITS=0 ./verify_128.sh
```

It gave:

| item | value |
|---|---|
| final layer | L18, `final.json` 292,681 bytes |
| one tx, k=4 | 65,924 tx bytes, 9,569,210 units, charged compute 161,894, transient 263,696, FITS |
| one tx, setup only (k=0) | 34,397 tx bytes, compute 101,067 |
| covenant | 66,061 tx bytes, compute 162,031, transient 264,244 |
| tampers | 12 one-tx tampers rejected, all covenant tampers rejected |
| result | `RESULT: PASS` |

If this test passes on your machine, the toolchain, patches, grinder and Kaspa test are working.

## Memory

Memory mode is set with `MEM_MODE`:
- **`auto`** (default): RAM when RAM plus free swap is at least the estimate (216 GB for the final layer), else disk.
- **`disk`**: every allocation of at least `SSD_MMAP_MB` MiB (default 64) becomes a shared mapping of an unlinked file in `SSD_DIR` (default `out/alloc`). The kernel pages it to that disk. Put `SSD_DIR` on the fastest disk with about 240 GB free:
  ```bash
  SSD_DIR=/mnt/nvme/alloc ./run_128.sh
  ```
  The files are unlinked as soon as they are created, so `ls` shows nothing and `df` shows the usage. The space is returned when the prover exits, including after a crash.
- **`ram`**: force RAM mode. Adding a large swap file is an alternative to disk mode.

## Resume after a crash

Re-run the same command, with the same `CHAIN`, `RPOW` and `BASE`:

```bash
./run_128.sh
```

What is reused:
- Finished layers are loaded from `out/proofs/*.bin` (`[Lk] RESUMED from ...`). Only the unfinished layer is proved again.
- The prover is deterministic, so the re-proved layer asks for the same pow digest. The grinder continues from the position saved in `out/grind-state/` (saved every 30 s, `resuming at candidate ...` in `out/logs/grind.log`).
- Finished pow searches are cached there, so they are not repeated.

If the crash happened during the 47-bit grind, the lost work is at most 30 s of grinding plus the final layer's proving time.

To start from scratch, delete `out/`. Do not delete `out/grind-state/` while a search for the same config is unfinished.

## Troubleshooting

### OpenCL / ROCm

- **The grinder cannot see the GPU.**
  - Run `grinder/build/grind64 list` (or `clinfo -l`).
  - `no OpenCL platforms`: the ICD is not installed or not registered in `/etc/OpenCL/vendors/`.
  - Check the group membership (`groups` should show `render` and `video`).
- **Choosing a device:**
  ```bash
  GRIND_PLATFORM=<p> GRIND_DEVICE=<d> ./run_128.sh            # indices from `grind64 list`
  GRIND_DEVICE_TYPE=all GRIND_PLATFORM=... ./run_128.sh      # allow non-GPU OpenCL devices
  ```
- **Consumer AMD GPUs that ROCm does not officially support** need a gfx override, for example:
  - `HSA_OVERRIDE_GFX_VERSION=10.3.0` for RDNA2;
  - `HSA_OVERRIDE_GFX_VERSION=11.0.0` for RDNA3.
  - Alternatively use Mesa rusticl: `RUSTICL_ENABLE=radeonsi`.
- **Self-test fails, or the kernel does not build.** See `out/logs/grind_selftest.log`. Try `GRIND_LAUNCH_MS=100`.
  - Check by hand with `grinder/build/grind64 check zero 22`. It must print `nonce=4295582345`.
- **No usable GPU:** use `GRINDER=cpu` (the multi-threaded C grinder, with checkpoints; `GRIND_THREADS=<n>`). `GRINDER=stwo` uses the prover's built-in SIMD grinder, which is faster per core on AVX2/AVX-512 but has no checkpoints.
- **Slow rate:** the launch size adapts so that each launch takes about `GRIND_LAUNCH_MS` (default 250 ms). Check `out/grind_rate.txt` and that nothing else is using the GPU.

### Disk and memory

- **`not enough free disk`:** point `SSD_DIR` at a bigger disk, free space, or use `FORCE=1` (at your own risk). The real use is about 150-220 GB.
- **`free space ... fell below`:** the run was stopped on purpose before the disk filled. Free space and re-run; it resumes.
- **The prover is killed by the OOM killer in RAM mode:** use `MEM_MODE=disk`, then re-run.

### Build

- **The Kaspa test does not compile with a different Rust version:** use the pinned toolchain:
  ```bash
  KASPA_CARGO="cargo +1.95.0" ./verify_128.sh
  ```
- **Without rustup:** use a nightly toolchain for the prover, or `RUSTC_BOOTSTRAP=1` with a stable toolchain of at least 1.94. Pass `KASPA_CARGO_FLAGS=--ignore-rust-version` if your toolchain is older than 1.95.
- **A shorter pipeline test first** (minutes, small proofs, not 128 bits):
  ```bash
  OUT=out-small CHAIN=b1q3f1p10,b2q4f4p22 RPOW=0,8 STWO_GRIND_MIN_BITS=20 ./run_128.sh
  OUT=out-small MIN_BITS=0 ./verify_128.sh
  ```

## What to send back

1. The full output of `./verify_128.sh` (`out/verify_report.txt`).
2. `out/layers.json`, `out/grind_rate.txt`, and these lines of `out/chain.log`:
   ```bash
   grep -E '^\[L|Maximum resident|Elapsed' out/chain.log
   ```
3. The last 50 lines of `out/logs/resources.log` and the last 20 lines of `out/logs/grind.log`.
4. The size and sha256 of `out/final.json`. These are printed at the top of the verify output; the file is expected to be about 1 MB.
5. The proof itself if possible: `gzip -k out/final.json`, then attach `out/final.json.gz`.
6. Hardware: CPU model and core count, RAM, GPU model, and whether disk mode was used (`grep "mode" out/logs/run_128.log`).
