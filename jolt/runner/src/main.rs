use std::{env, fs, path::PathBuf, process, sync::Arc, time::Instant};

use common::constants::RAM_START_ADDRESS;
use common::jolt_device::{JoltDevice, MemoryConfig, MemoryLayout};
use eyre::{bail, ensure, eyre, Result, WrapErr};
use jolt_akita::{AkitaChunkProfile, AkitaField, AkitaScheduleArtifacts, AkitaScheme};
use jolt_host::{GuestElf, JoltProgramSource, Program};
// Keep the inline libraries linked so their host-side registrations reach the tracer.
use jolt_inlines_keccak256 as _;
use jolt_inlines_sha2 as _;
use jolt_program::preprocess::JoltProgramPreprocessing;
use jolt_prover::akita::preprocessing::{preprocess_full, AkitaVc};
use jolt_prover::{JoltBackend, ProverConfig};
use jolt_transcript::{Keccak, ProverState, VerifierState};
use jolt_witness::{JoltVmWitnessConfig, JoltVmWitnessInputs, TraceBackend};
use object::{Object, ObjectSymbol};
use tracer::execution_backend::TracerBackend;

const USAGE: &str = "Usage: {} -e <elf_path> -i <input_file> [-p] [-m] [-f] [-o <output_file>]

  -e  guest ELF
  -i  input file (8-byte length header + payload), handed to the guest unchanged as Jolt's
      input region
  -p  prove with the Akita lattice PCS and verify the proof (default: execute only)
  -m  with -p: prove on the GPU with Jolt's Metal backend (zesu-jolt-runner-metal only)
  -f  with -p: prove even when the trace is estimated not to fit in this machine's memory
  -o  write the guest's output bytes here";

/// Prover memory per padded trace row, for the check `-p` makes before proving. Jolt proves
/// the whole trace in one piece and keeps it in memory, so a trace either fits or it does not.
/// Measured with the self-test guest on a 64 GB M2 Max (see the README): the CPU prover's peak
/// footprint was 29.5 GiB for 2^27 rows and 58.6 GiB for 2^28; the Metal prover's, 36.9 GiB for
/// 2^26. A guest that touches more memory than the self-test needs somewhat more.
const BYTES_PER_ROW_CPU: u64 = 235;
const BYTES_PER_ROW_METAL: u64 = 590;

/// Physical memory of this machine, in bytes.
fn physical_memory() -> u64 {
    // SAFETY: sysconf only reads system configuration.
    let (pages, page_size) = unsafe { (libc::sysconf(libc::_SC_PHYS_PAGES), libc::sysconf(libc::_SC_PAGESIZE)) };
    (pages.max(0) as u64).saturating_mul(page_size.max(0) as u64)
}

/// Rayon worker stack for Metal proofs, as Jolt's own Metal host sets it: they nest deeply
/// enough to overflow the default 2 MiB. Reserved address space, committed as touched.
#[cfg(feature = "metal")]
const RAYON_WORKER_STACK_BYTES: usize = 64 << 20;

fn main() -> Result<()> {
    // Jolt logs through `tracing`; RUST_LOG=info shows its stages.
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "warn".into()))
        .with_writer(std::io::stderr)
        .init();

    let args: Vec<String> = env::args().collect();
    let mut elf_path: Option<PathBuf> = None;
    let mut input_path: Option<PathBuf> = None;
    let mut output_path: Option<PathBuf> = None;
    let mut prove = false;
    let mut force = false;
    let mut metal = false;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "-p" => prove = true,
            "-f" => force = true,
            "-m" => metal = true,
            "-e" if i + 1 < args.len() => { elf_path = Some(PathBuf::from(&args[i + 1])); i += 1; }
            "-i" if i + 1 < args.len() => { input_path = Some(PathBuf::from(&args[i + 1])); i += 1; }
            "-o" if i + 1 < args.len() => { output_path = Some(PathBuf::from(&args[i + 1])); i += 1; }
            other => { eprintln!("unknown argument: {}", other); process::exit(1); }
        }
        i += 1;
    }
    let (Some(elf_path), Some(input_path)) = (elf_path, input_path) else {
        eprintln!("{}", USAGE.replace("{}", &args[0]));
        process::exit(1);
    };

    if metal && !cfg!(feature = "metal") {
        bail!("-m needs the Metal build of the runner: make runner-metal");
    }

    let elf = GuestElf::read(elf_path.clone()).map_err(|e| eyre!("reading {}: {e}", elf_path.display()))?;
    let input = fs::read(&input_path).wrap_err_with(|| format!("reading {}", input_path.display()))?;

    let memory_config = guest_memory_config(elf.bytes())?;
    ensure!(
        input.len() as u64 <= memory_config.max_input_size,
        "input is {} bytes; the guest's input region holds {} (__jolt_max_input_size in jolt.ld)",
        input.len(),
        memory_config.max_input_size
    );

    let mut program = Program::new("zesu-jolt");
    program.set_memory_config(memory_config);
    program.elf = Some(elf);

    let device = if prove {
        prove_and_verify(&mut program, &input, force, metal)?
    } else {
        let start = Instant::now();
        let (cycles, device) = program.execute_with_output(&input, &[], &[]);
        let secs = start.elapsed().as_secs_f64();
        eprintln!(
            "execute: {secs:.2}s, {} cycles ({:.1} M/s), padded trace 2^{}",
            group(cycles as u64),
            cycles as f64 / secs / 1e6,
            cycles.next_power_of_two().ilog2()
        );
        device
    };

    // The guest ended at `ebreak`: zesu returned a failure status or panicked.
    if device.panic {
        bail!("guest ended in failure (panic bit set)");
    }
    let output = guest_output(&device)?;
    if let Some(path) = output_path {
        fs::write(&path, &output).wrap_err_with(|| format!("writing {}", path.display()))?;
    }
    println!("output: {} bytes", output.len());
    Ok(())
}

/// Build the `MemoryConfig` from the `__jolt_*` symbols the guest was linked with, and check
/// that the layout Jolt derives from it puts every region where the guest expects it. The two
/// sides have no other way to agree.
fn guest_memory_config(elf: &[u8]) -> Result<MemoryConfig> {
    let file = object::File::parse(elf).map_err(|e| eyre!("parsing guest ELF: {e}"))?;
    let sym = |name: &str| -> Result<u64> {
        file.symbols()
            .find(|s| s.name() == Ok(name))
            .map(|s| s.address())
            .ok_or_else(|| eyre!("guest ELF has no `{name}` symbol; was it linked with jolt.ld?"))
    };
    let program_end = sym("__stack_bottom")?;
    let config = MemoryConfig {
        max_input_size: sym("__jolt_max_input_size")?,
        max_output_size: sym("__jolt_max_output_size")?,
        max_trusted_advice_size: 0,
        max_untrusted_advice_size: 0,
        stack_size: sym("__jolt_stack_size")?,
        heap_size: sym("__jolt_heap_size")?,
        program_size: Some(program_end - RAM_START_ADDRESS),
    };
    let layout = MemoryLayout::new(&config);
    for (name, host) in [
        ("__jolt_input_start", layout.input_start),
        ("__jolt_output_start", layout.output_start),
        ("__stack_bottom", layout.stack_end),
        ("__heap_end", layout.heap_end),
    ] {
        let guest = sym(name)?;
        ensure!(
            guest == host,
            "memory layout mismatch: the guest has {name} = {guest:#x}, Jolt derives {host:#x}; fix jolt.ld"
        );
    }
    Ok(config)
}

/// The guest's output region is an 8-byte length, then that many bytes. What Jolt reports is
/// the region up to the last doubleword the guest stored to, less any trailing zero bytes, so it
/// can be shorter or longer than the declared length; only zeros may lie past it.
fn guest_output(device: &JoltDevice) -> Result<Vec<u8>> {
    let mut raw = device.outputs.clone();
    if raw.len() < 8 {
        raw.resize(8, 0);
    }
    let len = u64::from_le_bytes(raw[..8].try_into().unwrap()) as usize;
    ensure!(
        len <= device.memory_layout.max_output_size as usize - 8,
        "guest output length header {len} exceeds the output region"
    );
    let mut out = raw[8..].to_vec();
    ensure!(
        out.iter().skip(len).all(|&b| b == 0),
        "guest wrote non-zero bytes past its declared output length {len}"
    );
    out.resize(len, 0);
    Ok(out)
}

/// Trace, prove with Akita and verify. The sequence follows Jolt's own Akita hosts
/// (crates/jolt-prover/src/profile.rs, crates/jolt-prover/tests/akita_e2e.rs); the SDK's
/// `#[jolt::provable]` host functions only prove with Dory.
fn prove_and_verify(program: &mut Program, input: &[u8], force: bool, metal: bool) -> Result<JoltDevice> {
    #[cfg(feature = "metal")]
    if metal {
        rayon::ThreadPoolBuilder::new()
            .stack_size(RAYON_WORKER_STACK_BYTES)
            .build_global()
            .map_err(|e| eyre!("building the Rayon pool: {e}"))?;
    }

    // Count the cycles first, without recording a trace (64 bytes a row), so a run that cannot
    // be proven here is refused before it takes the memory.
    let (cycles, _) = program.execute_with_output(input, &[], &[]);
    // Jolt's padding: the next power of two, with its own minimum for very short runs.
    let max_rows = ProverConfig::padded_trace_length::<AkitaField>(cycles).map_err(|e| eyre!("trace length: {e}"))?;
    let needed = max_rows as u64 * if metal { BYTES_PER_ROW_METAL } else { BYTES_PER_ROW_CPU };
    let available = physical_memory();
    if needed > available && !force {
        bail!(
            "{} cycles pad to a 2^{} trace, which needs about {:.0} GiB with Jolt's {} prover; this \
             machine has {:.0} GiB (Jolt has no continuations). Pass -f to try anyway",
            group(cycles as u64),
            max_rows.ilog2(),
            needed as f64 / (1u64 << 30) as f64,
            if metal { "Metal" } else { "CPU" },
            available as f64 / (1u64 << 30) as f64
        );
    }

    let start = Instant::now();
    let trace = program
        .trace_with_backend(&mut TracerBackend::new(), input, &[], &[])
        .map_err(|e| eyre!("trace failed: {e}"))?;
    ensure!(trace.dimensions.trace_length == cycles, "trace length differs from the execution's");
    eprintln!(
        "trace: {:.2?}, {} cycles, padded trace 2^{}",
        start.elapsed(),
        group(cycles as u64),
        max_rows.ilog2()
    );

    let jolt_program = Arc::new(program.build_jolt_program().map_err(|e| eyre!("decoding guest: {e}"))?);
    let layout = trace.device.memory_layout.clone();
    let program_preprocessing = JoltProgramPreprocessing::new(
        jolt_program.expanded_bytecode.clone(),
        jolt_program.memory_init.clone(),
        layout.clone(),
        jolt_program.entry_address,
        max_rows,
        program.instruction_profile(),
    )
    .map_err(|e| eyre!("program preprocessing: {e}"))?;
    let config = ProverConfig::derive_from_dimensions::<AkitaField>(
        trace.dimensions,
        &layout,
        program_preprocessing.ram.min_bytecode_address,
        program_preprocessing.ram.bytecode_words.len(),
        max_rows,
    )
    .map_err(|e| eyre!("deriving prover config: {e}"))?;

    // Metal: route the commitment and opening (stages 0 and 8) to the GPU. It has to precede
    // the Akita setup and holds for the rest of the process.
    #[cfg(feature = "metal")]
    if metal {
        jolt_akita::enable_metal_pcs();
    }

    let start = Instant::now();
    let preprocessing = preprocess_full(
        &AkitaScheduleArtifacts::shared_from_default_directory(AkitaChunkProfile::new(8, 2)),
        program_preprocessing,
        &config,
    )
    .map_err(|e| eyre!("Akita preprocessing: {e}"))?;
    eprintln!("setup: {:.2?} (RAM domain 2^{} doublewords)", start.elapsed(), config.ram_K.ilog2());

    let backend = JoltBackend::optimized();
    // The sumcheck stages on the GPU. Jolt's own Metal host (`profile --backend metal` in
    // a16z/jolt#2584) also prepares the Akita setup for reuse across proofs
    // (`with_resident_ntt_caches`); that is left out: with it, proofs of this guest at 2^24 and
    // above fail in the opening ("relation session final claim disagrees with its folded
    // oracle"), and one process here proves once.
    #[cfg(feature = "metal")]
    let backend = if metal {
        let start = Instant::now();
        let backend =
            JoltBackend::metal_for_trace(config.trace_length).map_err(|e| eyre!("Metal backend: {e}"))?;
        eprintln!("metal setup: {:.2?} (longer on first use: the shaders are compiled and cached)", start.elapsed());
        backend
    } else {
        backend
    };

    let public_io = trace.device.clone();
    let witness = TraceBackend::try_new(
        JoltVmWitnessConfig::new(config.trace_length.ilog2() as usize, config.ram_K, config.one_hot_config),
        JoltVmWitnessInputs::new(
            &jolt_program,
            &preprocessing.program_arc().ok_or_else(|| eyre!("preprocessing holds no full program"))?,
            trace,
        ),
    )
    .map_err(|e| eyre!("building witness: {e}"))?;

    let start = Instant::now();
    let proof = jolt_prover::akita::prove::<AkitaField, AkitaScheme, AkitaVc, ProverState<Keccak>>(
        backend.with_witness(&witness),
        &preprocessing,
        &config,
        None,
        &public_io,
    )
    .map_err(|e| eyre!("prove failed: {e}"))?;
    let secs = start.elapsed().as_secs_f64();
    let proof_size = bincode::serde::encode_to_vec(&proof, bincode::config::standard())
        .map_err(|e| eyre!("serializing proof: {e}"))?
        .len();
    eprintln!(
        "prove ({}): {secs:.2}s ({:.2} M cycles/s), proof {:.1} KiB",
        if metal { "Metal" } else { "CPU" },
        cycles as f64 / secs / 1e6,
        proof_size as f64 / 1024.0
    );

    let start = Instant::now();
    jolt_verifier::verify::<AkitaField, AkitaScheme, AkitaVc, VerifierState<'_, Keccak>>(
        &preprocessing.verifier,
        &public_io,
        &proof,
        None,
    )
    .map_err(|e| eyre!("proof did not verify: {e}"))?;
    eprintln!("verify: {:.2?}", start.elapsed());
    Ok(public_io)
}

fn group(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(c);
    }
    out
}
