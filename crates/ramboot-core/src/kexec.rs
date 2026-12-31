//! Minimal Disk Touch mode backend (`KexecStrategy`).
//!
//! Extracts ONLY the kernel and initramfs from a local `.iso` into a temporary
//! RAM-backed directory (`/run/ramboot/ramboot/<slug>` by default), calls
//! `kexec -l` with distro-specific ISO-loopback + RAM-copy parameters, and
//! leaves the physical disk, partitions, ESP, and UEFI NVRAM completely untouched.
//!
//! Safety note: `apply()` NEVER executes `kexec -e` automatically. The loaded
//! kernel sits idle in RAM until the user explicitly triggers `systemctl kexec`
//! (or `kexec -e`), or cancels cleanly with `ramboot undo` (`kexec -u`).

use std::fs;
use std::path::{Path, PathBuf};

use crate::error::{RambootError, Result};
use crate::guided::{
    CommandRunner, SystemRunner, remove_owned_files, slug_for_distro, validate_initrd_file,
    validate_kernel_header, validate_safe_relative_path, validate_staging_containment,
};
use crate::host::{
    HostSnapshot, StagingTarget, available_space_bytes, iso_fs_relative_path, probe_iso_label,
    probe_kexec_loaded, resolve_staging_target,
};
use crate::inspector::{DistroFamily, ImageDescriptor};
use crate::preflight::{CheckSeverity, PreflightChecker};
use crate::sha256::sha256_file;
use crate::state::{AppliedState, STATE_SCHEMA_VERSION, StagedFileRecord, StateStore};
use crate::strategy::{
    BootMode, BootStrategy, CompatibilityStatus, ExecutionPlan, PlanRequest, PlanStep,
    PlannedFileCopy, ProgressSink, VerificationReport,
};

pub const DEFAULT_KEXEC_WORKDIR: &str = "/run";
const MIB: u64 = 1024 * 1024;
const KEXEC_HEADROOM_BYTES: u64 = 32 * MIB;

pub struct KexecStrategy<R: CommandRunner = SystemRunner> {
    runner: R,
    state_store: StateStore,
    kexec_loaded_probe: Box<dyn Fn() -> Option<bool>>,
}

impl Default for KexecStrategy<SystemRunner> {
    fn default() -> Self {
        Self::new(StateStore::default())
    }
}

impl KexecStrategy<SystemRunner> {
    pub fn new(state_store: StateStore) -> Self {
        Self {
            runner: SystemRunner,
            state_store,
            kexec_loaded_probe: Box::new(probe_kexec_loaded),
        }
    }
}

impl<R: CommandRunner> KexecStrategy<R> {
    pub fn with_runner_and_probe(
        runner: R,
        state_store: StateStore,
        kexec_loaded_probe: impl Fn() -> Option<bool> + 'static,
    ) -> Self {
        Self {
            runner,
            state_store,
            kexec_loaded_probe: Box::new(kexec_loaded_probe),
        }
    }

    pub fn state_store(&self) -> &StateStore {
        &self.state_store
    }

    pub fn plan_with_iso_target(
        &self,
        host: &HostSnapshot,
        request: &PlanRequest,
        iso_target: &StagingTarget,
        workdir_root: &Path,
        workdir_available_bytes: Option<u64>,
        iso_label: Option<&str>,
    ) -> Result<ExecutionPlan> {
        let compat = PreflightChecker::new().evaluate_image(host, request.image.clone());
        if !compat.kexec.ready {
            let blockers: Vec<String> = compat
                .kexec
                .findings
                .iter()
                .filter(|f| f.severity == CheckSeverity::Blocker)
                .map(|f| f.message.clone())
                .collect();
            return Err(RambootError::PreflightBlocked(blockers.join("; ")));
        }

        let iso_path = Path::new(&request.image.source_path);
        if iso_path.is_dir() {
            return Err(RambootError::PreflightBlocked(
                "kexec loopback mode requires an `.iso` file (directories cannot be passed via `img_loop`/`iso-scan/filename`); use `--mode guided` for extracted trees"
                    .into(),
            ));
        }

        let mut warnings: Vec<String> = compat
            .kexec
            .findings
            .iter()
            .filter(|f| f.severity == CheckSeverity::Warning)
            .map(|f| f.message.clone())
            .collect();

        if host.memory.available_bytes < request.image.min_ram_bytes {
            warnings.push(format!(
                "Currently available RAM ({:.1} GiB) is below minimum RAM budget ({:.1} GiB); close heavy apps before jumping into the live OS.",
                gib(host.memory.available_bytes),
                gib(request.image.min_ram_bytes)
            ));
        }

        let iso_canonical = fs::canonicalize(iso_path).unwrap_or_else(|_| iso_path.to_path_buf());
        let iso_rel = iso_fs_relative_path(
            &iso_canonical,
            Path::new(&iso_target.mount_root),
            iso_target.btrfs_subvol.as_deref(),
        )?;

        if iso_target.fstype.eq_ignore_ascii_case("btrfs") {
            let subvol_note = iso_target
                .btrfs_subvol
                .as_deref()
                .map(|s| format!(" (detected subvolume `{s}`)"))
                .unwrap_or_default();
            warnings.push(format!(
                "ISO resides on a `btrfs` filesystem{subvol_note}. Loopback path is `{iso_rel}`; verify the target distro's initramfs supports btrfs if boot stalls."
            ));
        }

        let cmdline = build_kexec_cmdline(
            &request.image,
            iso_target.uuid.as_deref(),
            &iso_rel,
            iso_label,
        )?;

        let slug = slug_for_distro(request.image.distro);
        let staging_dir = workdir_root.join("ramboot").join(slug);

        let kernel_rel = validate_safe_relative_path(&request.image.kernel_path)?;
        let initrd_rel = validate_safe_relative_path(&request.image.initrd_path)?;

        let staged_entries = vec![
            PlannedFileCopy {
                source_in_image: request.image.kernel_path.clone(),
                dest_relative: kernel_rel.to_string_lossy().replace('\\', "/"),
                size_bytes: request.image.kernel_size_bytes,
            },
            PlannedFileCopy {
                source_in_image: request.image.initrd_path.clone(),
                dest_relative: initrd_rel.to_string_lossy().replace('\\', "/"),
                size_bytes: request.image.initrd_size_bytes,
            },
        ];

        let required_bytes = request
            .image
            .kernel_size_bytes
            .saturating_add(request.image.initrd_size_bytes)
            .saturating_add(KEXEC_HEADROOM_BYTES);

        if let Some(avail) = workdir_available_bytes
            && avail < required_bytes
        {
            return Err(RambootError::InsufficientSpace {
                path: workdir_root.to_path_buf(),
                required_bytes,
                available_bytes: avail,
            });
        }

        let kernel_dest = staging_dir.join(&kernel_rel);
        let initrd_dest = staging_dir.join(&initrd_rel);

        let steps = vec![
            PlanStep {
                description: format!(
                    "Create temporary RAM-backed workdir `{}`",
                    staging_dir.display()
                ),
                target: Some(staging_dir.to_string_lossy().to_string()),
                destructive: false,
            },
            PlanStep {
                description: format!(
                    "Extract only kernel + initrd ({:.1} MiB) from `{}` and compute SHA-256 digests",
                    (request.image.kernel_size_bytes + request.image.initrd_size_bytes) as f64
                        / MIB as f64,
                    request.image.source_path
                ),
                target: Some(staging_dir.to_string_lossy().to_string()),
                destructive: false,
            },
            PlanStep {
                description: format!(
                    "Load kernel into RAM via `kexec -l {} --initrd={} --command-line=...` (does NOT reboot automatically)",
                    kernel_dest.display(),
                    initrd_dest.display()
                ),
                target: Some("kernel kexec buffer (RAM)".into()),
                destructive: false,
            },
            PlanStep {
                description: format!(
                    "Save state manifest to `{}` for `status` and `undo`",
                    self.state_store.path().display()
                ),
                target: Some(self.state_store.path().to_string_lossy().to_string()),
                destructive: false,
            },
        ];

        Ok(ExecutionPlan {
            mode: BootMode::Kexec,
            image_path: iso_canonical.to_string_lossy().to_string(),
            cmdline,
            dry_run: request.dry_run,
            keep_rescue: false,
            staging_root: Some(workdir_root.to_string_lossy().to_string()),
            staging_dir: Some(staging_dir.to_string_lossy().to_string()),
            staging_fstype: Some(iso_target.fstype.clone()),
            staging_uuid: iso_target.uuid.clone(),
            staging_space_required_bytes: Some(required_bytes),
            staging_space_available_bytes: workdir_available_bytes,
            efi_disk: None,
            efi_part_number: None,
            efi_loader_path: None,
            efi_label: None,
            staged_entries,
            warnings,
            steps,
        })
    }

    fn run_checked(&self, program: &str, args: &[String]) -> Result<()> {
        let output = self.runner.run(program, args)?;
        if !output.success {
            let msg = if output.stderr.trim().is_empty() {
                output.stdout.trim().to_string()
            } else {
                output.stderr.trim().to_string()
            };
            if msg.to_ascii_lowercase().contains("permission denied")
                || msg.to_ascii_lowercase().contains("operation not permitted")
            {
                return Err(RambootError::PermissionDenied(format!(
                    "`{program}` failed: {msg} (try running with sudo)"
                )));
            }
            return Err(RambootError::CommandFailed {
                command: format!("{program} {}", args.join(" ")),
                message: msg,
            });
        }
        Ok(())
    }

    fn rollback_best_effort(
        &self,
        staging_dir: &Path,
        created_files: &[PathBuf],
        kexec_loaded: bool,
    ) {
        if kexec_loaded {
            let _ = self.runner.run("kexec", &["-u".to_string()]);
        }
        remove_owned_files(staging_dir, created_files);
    }
}

impl<R: CommandRunner> BootStrategy for KexecStrategy<R> {
    fn mode(&self) -> BootMode {
        BootMode::Kexec
    }

    fn check(&self, host: &HostSnapshot, image: &ImageDescriptor) -> CompatibilityStatus {
        let compat = PreflightChecker::new().evaluate_image(host, image.clone());
        if !compat.kexec.ready {
            CompatibilityStatus::Blocked
        } else if compat
            .kexec
            .findings
            .iter()
            .any(|f| f.severity == CheckSeverity::Warning)
            || host.memory.available_bytes < image.min_ram_bytes
        {
            CompatibilityStatus::Warning
        } else {
            CompatibilityStatus::Supported
        }
    }

    fn plan(&self, host: &HostSnapshot, request: &PlanRequest) -> Result<ExecutionPlan> {
        let iso_path = Path::new(&request.image.source_path);
        if iso_path.is_dir() {
            return Err(RambootError::PreflightBlocked(
                "kexec loopback mode requires an `.iso` file; use `--mode guided` for extracted directories"
                    .into(),
            ));
        }

        let iso_target = resolve_staging_target(iso_path, host)?;
        let workdir_root = request
            .staging_target
            .clone()
            .unwrap_or_else(|| PathBuf::from(DEFAULT_KEXEC_WORKDIR));

        let workdir_available = if workdir_root.exists() {
            available_space_bytes(&workdir_root).ok()
        } else if let Some(parent) = workdir_root.parent() {
            available_space_bytes(parent).ok()
        } else {
            None
        };

        let iso_label = probe_iso_label(iso_path);
        self.plan_with_iso_target(
            host,
            request,
            &iso_target,
            &workdir_root,
            workdir_available,
            iso_label.as_deref(),
        )
    }

    fn apply(&self, plan: &ExecutionPlan, progress: &mut dyn ProgressSink) -> Result<AppliedState> {
        if plan.dry_run {
            return Err(RambootError::InvalidState(
                "refusing to apply a dry-run execution plan".into(),
            ));
        }

        if let Some(existing) = self.state_store.load()? {
            let is_stale_kexec = existing.mode == BootMode::Kexec
                && (self.kexec_loaded_probe)() == Some(false)
                && existing
                    .staging_dir
                    .as_deref()
                    .is_some_and(|dir| !Path::new(dir).exists());

            if is_stale_kexec {
                // Previous kexec session was cleared by a reboot (tmpfs + RAM buffer gone).
                self.state_store.remove()?;
            } else {
                return Err(RambootError::InvalidState(format!(
                    "an active prepared state already exists (mode {:?}); run `ramboot status` or `ramboot undo` first",
                    existing.mode
                )));
            }
        }

        let staging_root = PathBuf::from(plan.staging_root.as_deref().ok_or_else(|| {
            RambootError::InvalidState("plan is missing staging_root (workdir)".into())
        })?);
        let staging_dir = PathBuf::from(
            plan.staging_dir
                .as_deref()
                .ok_or_else(|| RambootError::InvalidState("plan is missing staging_dir".into()))?,
        );

        validate_staging_containment(&staging_root, &staging_dir)?;

        if staging_dir.exists()
            && fs::read_dir(&staging_dir)
                .map(|mut it| it.next().is_some())
                .unwrap_or(false)
        {
            return Err(RambootError::InvalidState(format!(
                "workdir `{}` already exists and is not empty; remove stale files or run `ramboot undo`",
                staging_dir.display()
            )));
        }

        let iso_path = Path::new(&plan.image_path);
        if !iso_path.is_file() {
            return Err(RambootError::NotFound(iso_path.to_path_buf()));
        }

        if plan.staged_entries.len() != 2 {
            return Err(RambootError::InvalidState(format!(
                "kexec plan expected exactly 2 boot files (kernel + initrd), got {}",
                plan.staged_entries.len()
            )));
        }

        let total_steps = plan.staged_entries.len() + 3;
        let mut step_idx = 0usize;
        let mut created_files: Vec<PathBuf> = Vec::new();
        let mut kexec_loaded = false;

        let result = (|| -> Result<AppliedState> {
            step_idx += 1;
            progress.on_step(
                step_idx,
                total_steps,
                &format!("Creating temporary workdir {}", staging_dir.display()),
            );
            fs::create_dir_all(&staging_dir).map_err(|e| {
                if e.kind() == std::io::ErrorKind::PermissionDenied {
                    RambootError::PermissionDenied(format!(
                        "cannot create `{}`: {e} (try running with sudo)",
                        staging_dir.display()
                    ))
                } else {
                    RambootError::Io(e)
                }
            })?;

            let mut staged_files = Vec::with_capacity(2);
            let mut file_records = Vec::with_capacity(2);

            for entry in &plan.staged_entries {
                step_idx += 1;
                let rel = validate_safe_relative_path(&entry.dest_relative)?;
                let dest = staging_dir.join(&rel);
                progress.on_step(
                    step_idx,
                    total_steps,
                    &format!(
                        "Extracting {} ({:.1} MiB)",
                        entry.dest_relative,
                        entry.size_bytes as f64 / MIB as f64
                    ),
                );

                let args = vec![
                    "-xf".to_string(),
                    iso_path.to_string_lossy().to_string(),
                    "-C".to_string(),
                    staging_dir.to_string_lossy().to_string(),
                    entry.source_in_image.clone(),
                ];
                self.run_checked("bsdtar", &args)?;
                created_files.push(dest.clone());

                let meta = fs::symlink_metadata(&dest).map_err(|_| {
                    RambootError::VerificationFailed(format!(
                        "expected extracted file `{}` was not created",
                        dest.display()
                    ))
                })?;
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Err(RambootError::UnsafePath(format!(
                        "extracted entry `{}` is not a regular file",
                        dest.display()
                    )));
                }
                let actual_size = meta.len();
                if entry.size_bytes > 0 && actual_size != entry.size_bytes {
                    return Err(RambootError::VerificationFailed(format!(
                        "size mismatch for `{}`: expected {} bytes, got {} bytes",
                        entry.dest_relative, entry.size_bytes, actual_size
                    )));
                }
                let sha256 = sha256_file(&dest)?;
                staged_files.push(dest.to_string_lossy().to_string());
                file_records.push(StagedFileRecord {
                    relative_path: entry.dest_relative.clone(),
                    absolute_path: dest.to_string_lossy().to_string(),
                    size_bytes: actual_size,
                    sha256,
                });
            }

            let kernel_file = &staged_files[0];
            let initrd_file = &staged_files[1];

            // Validate extracted kernel & initrd headers BEFORE calling `kexec -l`.
            validate_kernel_header(Path::new(kernel_file), false)?;
            validate_initrd_file(Path::new(initrd_file))?;

            step_idx += 1;
            progress.on_step(
                step_idx,
                total_steps,
                "Loading kernel + initrd into RAM via `kexec -l` (will NOT reboot automatically)",
            );
            let args = kexec_load_args(kernel_file, initrd_file, &plan.cmdline);
            self.run_checked("kexec", &args)?;
            kexec_loaded = true;

            let state = AppliedState {
                schema_version: STATE_SCHEMA_VERSION,
                mode: BootMode::Kexec,
                source_image: plan.image_path.clone(),
                staging_root: Some(staging_root.to_string_lossy().to_string()),
                staging_dir: Some(staging_dir.to_string_lossy().to_string()),
                staged_files,
                file_records,
                efi_boot_num: None,
                efi_label: None,
                boot_next_armed: false,
                keep_rescue: false,
                created_at_unix: AppliedState::now_unix(),
            };

            step_idx += 1;
            progress.on_step(
                step_idx,
                total_steps,
                &format!(
                    "Writing state manifest {}",
                    self.state_store.path().display()
                ),
            );
            self.state_store.save(&state)?;
            Ok(state)
        })();

        if let Err(err) = result {
            self.rollback_best_effort(&staging_dir, &created_files, kexec_loaded);
            return Err(err);
        }

        result
    }

    fn verify(&self, state: &AppliedState) -> Result<VerificationReport> {
        let mut ok = true;
        let mut details = Vec::new();

        if Path::new(&state.source_image).is_file() {
            details.push(format!(
                "[OK]   Source ISO is present: {}",
                state.source_image
            ));
        } else {
            ok = false;
            details.push(format!(
                "[FAIL] Source ISO is missing: {} (required for loopback copytoram)",
                state.source_image
            ));
        }

        for rec in &state.file_records {
            let path = Path::new(&rec.absolute_path);
            if !path.is_file() {
                ok = false;
                details.push(format!(
                    "[FAIL] Missing extracted file: {}",
                    rec.absolute_path
                ));
                continue;
            }
            let meta = fs::metadata(path)?;
            if meta.len() != rec.size_bytes {
                ok = false;
                details.push(format!(
                    "[FAIL] Size mismatch for {}: expected {} bytes, got {} bytes",
                    rec.relative_path,
                    rec.size_bytes,
                    meta.len()
                ));
                continue;
            }
            let hash = sha256_file(path)?;
            if hash != rec.sha256 {
                ok = false;
                details.push(format!(
                    "[FAIL] SHA-256 mismatch for {}: expected {}, got {hash}",
                    rec.relative_path, rec.sha256
                ));
            } else {
                details.push(format!(
                    "[OK]   {} ({} bytes, sha256 {}...)",
                    rec.relative_path,
                    rec.size_bytes,
                    &hash[..12]
                ));
            }
        }

        match (self.kexec_loaded_probe)() {
            Some(true) => {
                details.push("[OK]   Kernel reports kexec image is loaded in RAM.".into())
            }
            Some(false) => {
                ok = false;
                details.push("[FAIL] Kernel reports no kexec image is currently loaded.".into());
            }
            None => details.push(
                "[WARN] Could not read `/sys/kernel/kexec_loaded` to confirm kernel buffer state."
                    .into(),
            ),
        }

        Ok(VerificationReport { ok, details })
    }

    fn undo(&self, state: &AppliedState) -> Result<()> {
        if (self.kexec_loaded_probe)().unwrap_or(true) {
            self.run_checked("kexec", &["-u".to_string()])?;
        }

        if let (Some(root), Some(dir)) = (&state.staging_root, &state.staging_dir) {
            let root_path = Path::new(root);
            let dir_path = Path::new(dir);
            validate_staging_containment(root_path, dir_path)?;
            let paths: Vec<PathBuf> = state.staged_files.iter().map(PathBuf::from).collect();
            remove_owned_files(dir_path, &paths);
        }

        self.state_store.remove()?;
        Ok(())
    }
}

pub fn build_kexec_cmdline(
    image: &ImageDescriptor,
    fs_uuid: Option<&str>,
    iso_fs_rel_path: &str,
    iso_label: Option<&str>,
) -> Result<String> {
    if !iso_fs_rel_path.starts_with('/') {
        return Err(RambootError::ParseError(format!(
            "ISO loopback path must start with `/`, got `{iso_fs_rel_path}`"
        )));
    }

    let cmdline = match image.distro {
        DistroFamily::Arch => {
            let uuid = fs_uuid.ok_or_else(|| {
                RambootError::PreflightBlocked(
                    "Arch Linux (archiso) kexec mode requires the ISO partition UUID".into(),
                )
            })?;
            format!(
                "archisobasedir=arch img_dev=/dev/disk/by-uuid/{uuid} img_loop={iso_fs_rel_path} copytoram"
            )
        }
        DistroFamily::Ubuntu => {
            format!("boot=casper iso-scan/filename={iso_fs_rel_path} toram")
        }
        DistroFamily::Debian => {
            format!("boot=live components findiso={iso_fs_rel_path} toram")
        }
        DistroFamily::Fedora => {
            if let Some(label) = iso_label {
                format!(
                    "root=live:CDLABEL={label} iso-scan/filename={iso_fs_rel_path} rd.live.ram=1"
                )
            } else {
                format!("rd.live.image iso-scan/filename={iso_fs_rel_path} rd.live.ram=1")
            }
        }
    };

    Ok(cmdline)
}

pub fn kexec_load_args(kernel_path: &str, initrd_path: &str, cmdline: &str) -> Vec<String> {
    vec![
        "-l".to_string(),
        kernel_path.to_string(),
        format!("--initrd={initrd_path}"),
        format!("--command-line={cmdline}"),
    ]
}

fn gib(bytes: u64) -> f64 {
    bytes as f64 / (1024.0 * 1024.0 * 1024.0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guided::CommandOutput;
    use crate::host::{FirmwareMode, LockdownMode, MemoryInfo, SecureBootState, ToolAvailability};
    use crate::inspector::PayloadFile;
    use std::cell::RefCell;
    use std::collections::BTreeMap;
    use std::rc::Rc;

    struct NoopProgress;
    impl ProgressSink for NoopProgress {
        fn on_step(&mut self, _index: usize, _total: usize, _message: &str) {}
    }

    #[derive(Clone)]
    struct MockKexecRunner {
        state: Rc<RefCell<MockKexecState>>,
    }

    struct MockKexecState {
        commands: Vec<(String, Vec<String>)>,
        loaded: bool,
        fail_load: bool,
    }

    impl MockKexecRunner {
        fn new(fail_load: bool) -> Self {
            Self {
                state: Rc::new(RefCell::new(MockKexecState {
                    commands: Vec::new(),
                    loaded: false,
                    fail_load,
                })),
            }
        }
    }

    impl CommandRunner for MockKexecRunner {
        fn run(&self, program: &str, args: &[String]) -> Result<CommandOutput> {
            self.state
                .borrow_mut()
                .commands
                .push((program.to_string(), args.to_vec()));

            match program {
                "bsdtar" => {
                    // Simulate `bsdtar -xf <iso> -C <dest> <member>`
                    let dest_idx = args.iter().position(|a| a == "-C").unwrap() + 1;
                    let dest = PathBuf::from(&args[dest_idx]);
                    let member = &args[dest_idx + 1];
                    let out_path = dest.join(member);
                    fs::create_dir_all(out_path.parent().unwrap())?;
                    if member.contains("vmlinuz") {
                        let mut bz = vec![0u8; 0x210];
                        bz[0x202..0x206].copy_from_slice(b"HdrS");
                        fs::write(&out_path, &bz)?;
                    } else {
                        fs::write(&out_path, b"boot-data-12")?;
                    }
                    Ok(CommandOutput {
                        success: true,
                        stdout: String::new(),
                        stderr: String::new(),
                    })
                }
                "kexec" => {
                    if args.iter().any(|a| a == "-l") {
                        if self.state.borrow().fail_load {
                            return Ok(CommandOutput {
                                success: false,
                                stdout: String::new(),
                                stderr: "simulated kexec_file_load failure".into(),
                            });
                        }
                        self.state.borrow_mut().loaded = true;
                        return Ok(CommandOutput {
                            success: true,
                            stdout: String::new(),
                            stderr: String::new(),
                        });
                    }
                    if args.iter().any(|a| a == "-u") {
                        self.state.borrow_mut().loaded = false;
                        return Ok(CommandOutput {
                            success: true,
                            stdout: String::new(),
                            stderr: String::new(),
                        });
                    }
                    Ok(CommandOutput {
                        success: false,
                        stdout: String::new(),
                        stderr: "unexpected kexec args".into(),
                    })
                }
                _ => Ok(CommandOutput {
                    success: false,
                    stdout: String::new(),
                    stderr: format!("unexpected program {program}"),
                }),
            }
        }
    }

    fn sample_host(lockdown: LockdownMode) -> HostSnapshot {
        let mut tools = BTreeMap::new();
        for name in ["kexec", "bsdtar", "efibootmgr"] {
            tools.insert(
                name.into(),
                ToolAvailability {
                    name: name.into(),
                    found: true,
                    path: Some(format!("/usr/bin/{name}")),
                },
            );
        }
        HostSnapshot {
            os: "linux".into(),
            arch: "x86_64".into(),
            kernel_release: Some("6.18.0".into()),
            firmware: FirmwareMode::Uefi,
            secure_boot: SecureBootState::Disabled,
            lockdown,
            memory: MemoryInfo {
                total_bytes: 16 * 1024 * MIB,
                available_bytes: 10 * 1024 * MIB,
            },
            root_mount: None,
            partitions: Vec::new(),
            batteries: Vec::new(),
            tools,
        }
    }

    fn sample_image(distro: DistroFamily, source_path: String) -> ImageDescriptor {
        let (kernel, initrd, rootfs, flag, cmdline) = match distro {
            DistroFamily::Arch => (
                "arch/boot/x86_64/vmlinuz-linux",
                "arch/boot/x86_64/initramfs-linux.img",
                "arch/x86_64/airootfs.sfs",
                "copytoram",
                "copytoram",
            ),
            DistroFamily::Ubuntu => (
                "casper/vmlinuz",
                "casper/initrd",
                "casper/minimal.squashfs",
                "toram",
                "boot=casper toram",
            ),
            DistroFamily::Debian => (
                "live/vmlinuz",
                "live/initrd.img",
                "live/filesystem.squashfs",
                "toram",
                "boot=live components toram",
            ),
            DistroFamily::Fedora => (
                "images/pxeboot/vmlinuz",
                "images/pxeboot/initrd.img",
                "LiveOS/squashfs.img",
                "rd.live.ram=1",
                "rd.live.ram=1",
            ),
        };
        ImageDescriptor {
            source_path,
            image_size_bytes: 1024,
            distro,
            kernel_path: kernel.into(),
            kernel_size_bytes: 0x210,
            initrd_path: initrd.into(),
            initrd_size_bytes: 12,
            rootfs_path: rootfs.into(),
            rootfs_size_bytes: 512,
            payload_files: vec![PayloadFile {
                path: rootfs.into(),
                size_bytes: 512,
            }],
            total_staged_bytes: 0x210 + 12 + 512,
            ram_boot_param: flag.into(),
            recommended_cmdline: cmdline.into(),
            min_ram_bytes: 512 * MIB,
            recommended_ram_bytes: 2 * 1024 * MIB,
            exceeds_fat32_limit: false,
            raw_iso_exceeds_fat32: false,
            any_component_exceeds_fat32: false,
            entry_count: 10,
        }
    }

    #[test]
    fn builds_distro_specific_kexec_cmdlines() {
        let arch = sample_image(DistroFamily::Arch, "/iso/arch.iso".into());
        assert_eq!(
            build_kexec_cmdline(&arch, Some("1234-ABCD"), "/@home/u/arch.iso", None).unwrap(),
            "archisobasedir=arch img_dev=/dev/disk/by-uuid/1234-ABCD img_loop=/@home/u/arch.iso copytoram"
        );

        let ubuntu = sample_image(DistroFamily::Ubuntu, "/iso/ubuntu.iso".into());
        assert_eq!(
            build_kexec_cmdline(&ubuntu, None, "/@home/u/ubuntu.iso", None).unwrap(),
            "boot=casper iso-scan/filename=/@home/u/ubuntu.iso toram"
        );

        let debian = sample_image(DistroFamily::Debian, "/iso/debian.iso".into());
        assert_eq!(
            build_kexec_cmdline(&debian, None, "/debian.iso", None).unwrap(),
            "boot=live components findiso=/debian.iso toram"
        );

        let fedora = sample_image(DistroFamily::Fedora, "/iso/fedora.iso".into());
        assert_eq!(
            build_kexec_cmdline(&fedora, None, "/fedora.iso", Some("Fedora-WS-Live")).unwrap(),
            "root=live:CDLABEL=Fedora-WS-Live iso-scan/filename=/fedora.iso rd.live.ram=1"
        );
    }

    #[test]
    fn apply_verify_and_undo_kexec_happy_path() {
        let base = std::env::temp_dir().join(format!("ramboot_kexec_ok_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let iso_dir = base.join("iso");
        let workdir = base.join("run");
        let state_path = base.join("state/state.json");
        fs::create_dir_all(&iso_dir).unwrap();
        fs::create_dir_all(&workdir).unwrap();
        let iso_file = iso_dir.join("ubuntu.iso");
        fs::write(&iso_file, b"fake-iso").unwrap();

        let mock = MockKexecRunner::new(false);
        let probe_state = mock.state.clone();
        let strategy = KexecStrategy::with_runner_and_probe(
            mock.clone(),
            StateStore::new(&state_path),
            move || Some(probe_state.borrow().loaded),
        );

        let target = StagingTarget {
            input_path: iso_file.to_string_lossy().to_string(),
            mount_root: iso_dir.to_string_lossy().to_string(),
            source: "/dev/nvme0n1p3".into(),
            btrfs_subvol: Some("/@home".into()),
            fstype: "btrfs".into(),
            uuid: Some("9999-8888".into()),
            partuuid: None,
            disk_path: Some("/dev/nvme0n1".into()),
            part_number: Some(3),
            available_bytes: 100 * 1024 * MIB,
        };

        let image = sample_image(DistroFamily::Ubuntu, iso_file.to_string_lossy().to_string());
        let plan = strategy
            .plan_with_iso_target(
                &sample_host(LockdownMode::None),
                &PlanRequest {
                    image,
                    staging_target: Some(workdir.clone()),
                    keep_rescue: false,
                    dry_run: false,
                },
                &target,
                &workdir,
                Some(2 * 1024 * MIB),
                None,
            )
            .unwrap();

        assert_eq!(plan.mode, BootMode::Kexec);
        assert!(plan.cmdline.contains("iso-scan/filename=/@home/ubuntu.iso"));
        assert!(plan.warnings.iter().any(|w| w.contains("btrfs")));

        let applied = strategy.apply(&plan, &mut NoopProgress).unwrap();
        assert_eq!(applied.mode, BootMode::Kexec);
        assert!(mock.state.borrow().loaded);
        assert!(
            !mock
                .state
                .borrow()
                .commands
                .iter()
                .any(|(p, a)| p == "kexec" && a.iter().any(|f| f == "-e" || f == "--exec"))
        );

        let verify_ok = strategy.verify(&applied).unwrap();
        assert!(verify_ok.ok);

        // Removing the loaded bit makes verify() fail cleanly.
        mock.state.borrow_mut().loaded = false;
        assert!(!strategy.verify(&applied).unwrap().ok);
        mock.state.borrow_mut().loaded = true;

        strategy.undo(&applied).unwrap();
        assert!(!mock.state.borrow().loaded);
        assert!(!workdir.join("ramboot/ubuntu-live").exists());
        assert!(!state_path.exists());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn rolls_back_extracted_files_if_kexec_load_fails() {
        let base = std::env::temp_dir().join(format!("ramboot_kexec_rb_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let iso_dir = base.join("iso");
        let workdir = base.join("run");
        let state_path = base.join("state/state.json");
        fs::create_dir_all(&iso_dir).unwrap();
        fs::create_dir_all(&workdir).unwrap();
        let iso_file = iso_dir.join("arch.iso");
        fs::write(&iso_file, b"fake-iso").unwrap();

        let mock = MockKexecRunner::new(true);
        let probe_state = mock.state.clone();
        let strategy = KexecStrategy::with_runner_and_probe(
            mock.clone(),
            StateStore::new(&state_path),
            move || Some(probe_state.borrow().loaded),
        );

        let target = StagingTarget {
            input_path: iso_file.to_string_lossy().to_string(),
            mount_root: iso_dir.to_string_lossy().to_string(),
            source: "/dev/nvme0n1p3".into(),
            btrfs_subvol: None,
            fstype: "ext4".into(),
            uuid: Some("aaaa-bbbb".into()),
            partuuid: None,
            disk_path: Some("/dev/nvme0n1".into()),
            part_number: Some(3),
            available_bytes: 100 * 1024 * MIB,
        };

        let image = sample_image(DistroFamily::Arch, iso_file.to_string_lossy().to_string());
        let plan = strategy
            .plan_with_iso_target(
                &sample_host(LockdownMode::None),
                &PlanRequest {
                    image,
                    staging_target: Some(workdir.clone()),
                    keep_rescue: false,
                    dry_run: false,
                },
                &target,
                &workdir,
                Some(2 * 1024 * MIB),
                None,
            )
            .unwrap();

        assert!(strategy.apply(&plan, &mut NoopProgress).is_err());
        assert!(!mock.state.borrow().loaded);
        assert!(!workdir.join("ramboot/arch-live").exists());
        assert!(!state_path.exists());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn blocks_kexec_when_locked_down_or_source_is_dir() {
        let base = std::env::temp_dir().join(format!("ramboot_kexec_blk_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        let strategy = KexecStrategy::with_runner_and_probe(
            MockKexecRunner::new(false),
            StateStore::new(base.join("state.json")),
            || Some(false),
        );
        let target = StagingTarget {
            input_path: base.to_string_lossy().to_string(),
            mount_root: base.to_string_lossy().to_string(),
            source: "/dev/sda1".into(),
            btrfs_subvol: None,
            fstype: "ext4".into(),
            uuid: Some("1111-2222".into()),
            partuuid: None,
            disk_path: Some("/dev/sda".into()),
            part_number: Some(1),
            available_bytes: 10 * 1024 * MIB,
        };

        // Directory source rejected.
        let dir_img = sample_image(DistroFamily::Arch, base.to_string_lossy().to_string());
        assert!(
            strategy
                .plan_with_iso_target(
                    &sample_host(LockdownMode::None),
                    &PlanRequest {
                        image: dir_img,
                        staging_target: Some(base.clone()),
                        keep_rescue: false,
                        dry_run: true,
                    },
                    &target,
                    &base,
                    Some(10 * 1024 * MIB),
                    None,
                )
                .is_err()
        );

        // Lockdown rejected.
        let iso_file = base.join("arch.iso");
        fs::write(&iso_file, b"fake").unwrap();
        let iso_img = sample_image(DistroFamily::Arch, iso_file.to_string_lossy().to_string());
        assert!(
            strategy
                .plan_with_iso_target(
                    &sample_host(LockdownMode::Integrity),
                    &PlanRequest {
                        image: iso_img,
                        staging_target: Some(base.clone()),
                        keep_rescue: false,
                        dry_run: true,
                    },
                    &target,
                    &base,
                    Some(10 * 1024 * MIB),
                    None,
                )
                .is_err()
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn auto_clears_stale_kexec_manifest_after_reboot() {
        let base = std::env::temp_dir().join(format!("ramboot_kexec_stale_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let iso_dir = base.join("iso");
        let workdir = base.join("run");
        let state_path = base.join("state/state.json");
        fs::create_dir_all(&iso_dir).unwrap();
        fs::create_dir_all(&workdir).unwrap();
        let iso_file = iso_dir.join("arch.iso");
        fs::write(&iso_file, b"fake-iso").unwrap();

        // Simulate a leftover manifest from a previous kexec session whose tmpfs dir
        // and kernel kexec buffer were cleared by a reboot.
        let store = StateStore::new(&state_path);
        store
            .save(&AppliedState {
                schema_version: STATE_SCHEMA_VERSION,
                mode: BootMode::Kexec,
                source_image: iso_file.to_string_lossy().to_string(),
                staging_root: Some(workdir.to_string_lossy().to_string()),
                staging_dir: Some(
                    workdir
                        .join("ramboot/arch-live")
                        .to_string_lossy()
                        .to_string(),
                ),
                staged_files: Vec::new(),
                file_records: Vec::new(),
                efi_boot_num: None,
                efi_label: None,
                boot_next_armed: false,
                keep_rescue: false,
                created_at_unix: 0,
            })
            .unwrap();

        let mock = MockKexecRunner::new(false);
        let probe_state = mock.state.clone();
        let strategy = KexecStrategy::with_runner_and_probe(mock.clone(), store, move || {
            Some(probe_state.borrow().loaded)
        });

        let target = StagingTarget {
            input_path: iso_file.to_string_lossy().to_string(),
            mount_root: iso_dir.to_string_lossy().to_string(),
            source: "/dev/vda2".into(),
            btrfs_subvol: Some("/@home".into()),
            fstype: "btrfs".into(),
            uuid: Some("aaaa-bbbb".into()),
            partuuid: None,
            disk_path: Some("/dev/vda".into()),
            part_number: Some(2),
            available_bytes: 10 * 1024 * MIB,
        };

        let image = sample_image(DistroFamily::Arch, iso_file.to_string_lossy().to_string());
        let plan = strategy
            .plan_with_iso_target(
                &sample_host(LockdownMode::None),
                &PlanRequest {
                    image,
                    staging_target: Some(workdir.clone()),
                    keep_rescue: false,
                    dry_run: false,
                },
                &target,
                &workdir,
                Some(2 * 1024 * MIB),
                None,
            )
            .unwrap();

        // Should succeed instead of blocking on the stale post-reboot manifest.
        let applied = strategy.apply(&plan, &mut NoopProgress).unwrap();
        assert_eq!(applied.mode, BootMode::Kexec);
        assert!(mock.state.borrow().loaded);

        let _ = fs::remove_dir_all(&base);
    }
}
