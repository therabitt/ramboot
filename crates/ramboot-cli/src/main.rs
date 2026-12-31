mod tui;

use std::io::{self, IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use ramboot_core::{
    BootMode, BootStrategy, CheckFinding, CheckSeverity, DEFAULT_KEXEC_WORKDIR, DEFAULT_STATE_PATH,
    EfiBootNextStrategy, ExecutionPlan, HostAdapter, ImageInspector, IpxeEspStrategy, IsoInspector,
    KexecStrategy, LinuxHost, ModeReadiness, PlanRequest, PreflightChecker, ProgressSink,
    StateStore, SystemRunner, cleanup_manifest, delete_orphan_efi_entry, discover_cleanup,
};

struct CliProgress;

impl ProgressSink for CliProgress {
    fn on_step(&mut self, index: usize, total: usize, message: &str) {
        eprintln!("[{index}/{total}] {message}");
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        if io::stdin().is_terminal() && io::stdout().is_terminal() {
            return tui::run_tui(make_state_store(None));
        }
        print_help();
        return Ok(());
    }
    if matches!(args[0].as_str(), "help" | "-h" | "--help") {
        print_help();
        return Ok(());
    }

    if matches!(args[0].as_str(), "-V" | "--version" | "version") {
        println!("ramboot {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }

    let command = args[0].as_str();
    let rest = &args[1..];

    match command {
        "doctor" => {
            let opts = parse_args(rest, &["--json"])?;
            if !opts.positionals.is_empty() {
                return Err(
                    format!("unexpected argument `{}` for `doctor`", opts.positionals[0]).into(),
                );
            }
            cmd_doctor(opts.has("--json"))
        }
        "inspect" => {
            let opts = parse_args(rest, &["--json", "--verbose"])?;
            if opts.positionals.len() != 1 {
                return Err("usage: `ramboot inspect <iso-or-dir> [--verbose] [--json]`".into());
            }
            cmd_inspect(
                PathBuf::from(&opts.positionals[0]),
                opts.has("--verbose"),
                opts.has("--json"),
            )
        }
        "plan" => {
            let opts = parse_args(
                rest,
                &[
                    "--json",
                    "--keep-rescue",
                    "--mode",
                    "--staging",
                    "--workdir",
                    "--efi",
                    "--state",
                ],
            )?;
            let mode = parse_mode(opts.value("--mode").unwrap_or("guided"))?;
            let state_store = make_state_store(opts.value("--state"));
            match mode {
                BootMode::Ipxe => {
                    if !opts.positionals.is_empty() {
                        return Err("usage: `ramboot plan --mode ipxe --efi <path> --staging <esp-mount> [--keep-rescue] [--state <path>] [--json]`".into());
                    }
                    let efi = opts
                        .value("--efi")
                        .map(PathBuf::from)
                        .ok_or("missing required `--efi <path>` argument for `--mode ipxe`")?;
                    let staging = opts.value("--staging").map(PathBuf::from).ok_or(
                        "missing required `--staging <esp-mount>` argument for `--mode ipxe`",
                    )?;
                    cmd_plan_ipxe(
                        efi,
                        staging,
                        opts.has("--keep-rescue"),
                        state_store,
                        opts.has("--json"),
                    )
                }
                BootMode::Guided | BootMode::Kexec => {
                    if opts.positionals.len() != 1 {
                        return Err("usage: `ramboot plan <iso-or-dir> --mode <guided|kexec> [--staging <path> | --workdir <path>] [--keep-rescue] [--state <path>] [--json]`".into());
                    }
                    let staging = match mode {
                        BootMode::Guided => {
                            Some(opts.value("--staging").map(PathBuf::from).ok_or(
                                "missing required `--staging <path>` argument for `--mode guided`",
                            )?)
                        }
                        BootMode::Kexec => opts.value("--workdir").map(PathBuf::from),
                        BootMode::Ipxe => unreachable!(),
                    };
                    cmd_plan(
                        PathBuf::from(&opts.positionals[0]),
                        mode,
                        staging,
                        opts.has("--keep-rescue"),
                        state_store,
                        opts.has("--json"),
                    )
                }
            }
        }
        "prepare" => {
            let opts = parse_args(
                rest,
                &[
                    "--json",
                    "--keep-rescue",
                    "--dry-run",
                    "--yes",
                    "--mode",
                    "--staging",
                    "--workdir",
                    "--efi",
                    "--state",
                ],
            )?;
            let mode = parse_mode(opts.value("--mode").unwrap_or("guided"))?;
            let state_store = make_state_store(opts.value("--state"));
            match mode {
                BootMode::Ipxe => {
                    if !opts.positionals.is_empty() {
                        return Err("usage: `ramboot prepare --mode ipxe --efi <path> --staging <esp-mount> [--dry-run] [--keep-rescue] [--yes] [--state <path>] [--json]`".into());
                    }
                    let efi = opts
                        .value("--efi")
                        .map(PathBuf::from)
                        .ok_or("missing required `--efi <path>` argument for `--mode ipxe`")?;
                    let staging = opts.value("--staging").map(PathBuf::from).ok_or(
                        "missing required `--staging <esp-mount>` argument for `--mode ipxe`",
                    )?;
                    cmd_prepare_ipxe(
                        efi,
                        staging,
                        opts.has("--keep-rescue"),
                        opts.has("--dry-run"),
                        opts.has("--yes"),
                        state_store,
                        opts.has("--json"),
                    )
                }
                BootMode::Guided | BootMode::Kexec => {
                    if opts.positionals.len() != 1 {
                        return Err("usage: `ramboot prepare <iso-or-dir> --mode <guided|kexec> [--staging <path> | --workdir <path>] [--dry-run] [--keep-rescue] [--yes] [--state <path>] [--json]`".into());
                    }
                    let staging = match mode {
                        BootMode::Guided => {
                            Some(opts.value("--staging").map(PathBuf::from).ok_or(
                                "missing required `--staging <path>` argument for `--mode guided`",
                            )?)
                        }
                        BootMode::Kexec => opts.value("--workdir").map(PathBuf::from),
                        BootMode::Ipxe => unreachable!(),
                    };
                    cmd_prepare(
                        PathBuf::from(&opts.positionals[0]),
                        mode,
                        staging,
                        opts.has("--keep-rescue"),
                        opts.has("--dry-run"),
                        opts.has("--yes"),
                        state_store,
                        opts.has("--json"),
                    )
                }
            }
        }
        "status" => {
            let opts = parse_args(rest, &["--json", "--verify", "--state"])?;
            if !opts.positionals.is_empty() {
                return Err(
                    format!("unexpected argument `{}` for `status`", opts.positionals[0]).into(),
                );
            }
            let state_store = make_state_store(opts.value("--state"));
            cmd_status(state_store, opts.has("--verify"), opts.has("--json"))
        }
        "undo" | "cancel" => {
            let opts = parse_args(rest, &["--json", "--yes", "--state"])?;
            if !opts.positionals.is_empty() {
                return Err(format!(
                    "unexpected argument `{}` for `{command}`",
                    opts.positionals[0]
                )
                .into());
            }
            let state_store = make_state_store(opts.value("--state"));
            cmd_undo(state_store, opts.has("--yes"), opts.has("--json"))
        }
        "cleanup" => {
            let opts = parse_args(rest, &["--json", "--yes", "--force", "--state"])?;
            if !opts.positionals.is_empty() {
                return Err(format!(
                    "unexpected argument `{}` for `cleanup`",
                    opts.positionals[0]
                )
                .into());
            }
            let state_store = make_state_store(opts.value("--state"));
            cmd_cleanup(
                state_store,
                opts.has("--force"),
                opts.has("--yes"),
                opts.has("--json"),
            )
        }
        "tui" => {
            let opts = parse_args(rest, &["--state"])?;
            if !opts.positionals.is_empty() {
                return Err(
                    format!("unexpected argument `{}` for `tui`", opts.positionals[0]).into(),
                );
            }
            let state_store = make_state_store(opts.value("--state"));
            tui::run_tui(state_store)
        }
        other => Err(format!("unknown command `{other}` (run `ramboot help` for usage)").into()),
    }
}

struct ParsedArgs {
    positionals: Vec<String>,
    flags: Vec<String>,
    values: Vec<(String, String)>,
}

impl ParsedArgs {
    fn has(&self, flag: &str) -> bool {
        self.flags.iter().any(|f| f == flag)
    }

    fn value(&self, key: &str) -> Option<&str> {
        self.values
            .iter()
            .rev()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }
}

fn parse_args(args: &[String], allowed: &[&str]) -> Result<ParsedArgs, Box<dyn std::error::Error>> {
    let value_flags = ["--mode", "--staging", "--workdir", "--efi", "--state"];
    let mut out = ParsedArgs {
        positionals: Vec::new(),
        flags: Vec::new(),
        values: Vec::new(),
    };

    let mut i = 0;
    while i < args.len() {
        let token = &args[i];
        if token == "--" {
            out.positionals.extend(args[i + 1..].iter().cloned());
            break;
        }
        if let Some((k, v)) = token.split_once('=')
            && k.starts_with("--")
        {
            if !allowed.contains(&k) || !value_flags.contains(&k) {
                return Err(format!("unknown flag `{k}` (run `ramboot help` for usage)").into());
            }
            out.values.push((k.to_string(), v.to_string()));
            i += 1;
            continue;
        }
        if token.starts_with('-') {
            if !allowed.contains(&token.as_str()) {
                return Err(
                    format!("unknown flag `{token}` (run `ramboot help` for usage)").into(),
                );
            }
            if value_flags.contains(&token.as_str()) {
                let Some(val) = args.get(i + 1) else {
                    return Err(format!("flag `{token}` requires a value").into());
                };
                out.values.push((token.clone(), val.clone()));
                i += 2;
                continue;
            }
            out.flags.push(token.clone());
            i += 1;
            continue;
        }
        out.positionals.push(token.clone());
        i += 1;
    }

    Ok(out)
}

fn parse_mode(raw: &str) -> Result<BootMode, Box<dyn std::error::Error>> {
    match raw.to_ascii_lowercase().as_str() {
        "guided" => Ok(BootMode::Guided),
        "kexec" => Ok(BootMode::Kexec),
        "ipxe" | "netboot" => Ok(BootMode::Ipxe),
        other => {
            Err(format!("unknown mode `{other}` (expected `guided`, `kexec`, or `ipxe`)").into())
        }
    }
}

fn make_state_store(override_path: Option<&str>) -> StateStore {
    match override_path {
        Some(path) => StateStore::new(path),
        None => StateStore::new(DEFAULT_STATE_PATH),
    }
}

fn cmd_doctor(json: bool) -> Result<(), Box<dyn std::error::Error>> {
    let host = LinuxHost::new().snapshot()?;
    let report = PreflightChecker::new().doctor(&host);

    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }

    println!("ramboot doctor (read-only)\n");
    println!(
        "Host:     {} / {} (kernel {})",
        host.os,
        host.arch,
        host.kernel_release.as_deref().unwrap_or("unknown")
    );
    println!("Firmware: {:?}", host.firmware);
    println!(
        "Security: Secure Boot {:?}, Lockdown {:?}",
        host.secure_boot, host.lockdown
    );
    println!(
        "Memory:   {:.1} GiB total / {:.1} GiB available",
        gib(host.memory.total_bytes),
        gib(host.memory.available_bytes)
    );
    if let Some(root) = &host.root_mount {
        println!("Root FS:  {} ({})", root.fstype, root.source);
    }

    println!("\nGeneral:");
    for f in &report.general_findings {
        print_finding(f);
    }

    print_mode(&report.guided);
    print_mode(&report.kexec);

    println!("\nPartitions:");
    if host.partitions.is_empty() {
        println!("  (none detected)");
    } else {
        for p in &host.partitions {
            let mount_display = match (&p.mount_point, p.mount_points.len()) {
                (Some(primary), n) if n > 1 => format!("{primary} (+{} more)", n - 1),
                (Some(primary), _) => primary.clone(),
                (None, _) => String::new(),
            };
            println!(
                "  {:<16} {:>7.1} GiB  {:<8} {}",
                p.path,
                gib(p.size_bytes),
                p.fstype.as_deref().unwrap_or("-"),
                mount_display
            );
        }
    }

    println!("\nTools:");
    for tool in host.tools.values() {
        let marker = if tool.found { "OK" } else { "--" };
        let detail = tool.path.as_deref().unwrap_or("not found");
        println!("  [{marker}] {:<12} {detail}", tool.name);
    }

    println!(
        "\nRecommended mode: {}",
        report
            .recommended_mode
            .map(|m| m.label())
            .unwrap_or("none currently ready")
    );
    Ok(())
}

fn cmd_inspect(path: PathBuf, verbose: bool, json: bool) -> Result<(), Box<dyn std::error::Error>> {
    let image = IsoInspector::new().inspect(&path)?;
    let host = LinuxHost::new().snapshot()?;
    let compat = PreflightChecker::new().evaluate_image(&host, image);

    if json {
        println!("{}", serde_json::to_string_pretty(&compat)?);
        return Ok(());
    }

    let img = &compat.image;
    println!("ramboot inspect (read-only)\n");
    println!("Source:         {}", img.source_path);
    println!("Distro:         {}", img.distro.display_name());
    println!(
        "Image size:     {:.2} GiB ({} entries)",
        gib(img.image_size_bytes),
        img.entry_count
    );
    println!(
        "Kernel:         {} ({:.1} MiB)",
        img.kernel_path,
        mib(img.kernel_size_bytes)
    );
    println!(
        "Initrd:         {} ({:.1} MiB)",
        img.initrd_path,
        mib(img.initrd_size_bytes)
    );
    if img.payload_files.len() <= 1 {
        println!(
            "Rootfs:         {} ({:.2} GiB)",
            img.rootfs_path,
            gib(img.rootfs_size_bytes)
        );
    } else if verbose || img.payload_files.len() <= 5 {
        println!(
            "Rootfs layers:  {} files ({:.2} GiB total)",
            img.payload_files.len(),
            gib(img.rootfs_size_bytes)
        );
        for layer in &img.payload_files {
            println!(
                "                - {} ({:.2} GiB)",
                layer.path,
                gib(layer.size_bytes)
            );
        }
    } else {
        let mut by_size: Vec<_> = img.payload_files.iter().collect();
        by_size.sort_by(|a, b| {
            b.size_bytes
                .cmp(&a.size_bytes)
                .then_with(|| a.path.cmp(&b.path))
        });
        let shown = 3;
        println!(
            "Rootfs layers:  {} files ({:.2} GiB total)",
            img.payload_files.len(),
            gib(img.rootfs_size_bytes)
        );
        for layer in by_size.iter().take(shown) {
            println!(
                "                - {} ({:.2} GiB)",
                layer.path,
                gib(layer.size_bytes)
            );
        }
        println!(
            "                ... and {} smaller layer(s) (use `--verbose` or `--json` to list all)",
            img.payload_files.len() - shown
        );
    }
    println!("Total staged:   {:.2} GiB", gib(img.total_staged_bytes));
    println!("RAM boot flag:  {}", img.ram_boot_param);
    println!("Cmdline hint:   {}", img.recommended_cmdline);
    println!(
        "RAM budget:     {:.2} GiB min / {:.2} GiB recommended",
        gib(img.min_ram_bytes),
        gib(img.recommended_ram_bytes)
    );
    if img.any_component_exceeds_fat32 {
        println!("FAT32 warning:  one or more component files exceed 4 GiB");
    } else if img.raw_iso_exceeds_fat32 {
        println!("FAT32 note:     raw ISO exceeds 4 GiB, but extracted components fit on FAT32");
    }

    print_mode(&compat.guided);
    print_mode(&compat.kexec);

    println!(
        "\nRecommended mode: {}",
        compat
            .recommended_mode
            .map(|m| m.label())
            .unwrap_or("none currently ready")
    );
    Ok(())
}

fn build_strategy(mode: BootMode, state_store: StateStore) -> Box<dyn BootStrategy> {
    match mode {
        BootMode::Guided => Box::new(EfiBootNextStrategy::new(state_store)),
        BootMode::Kexec => Box::new(KexecStrategy::new(state_store)),
        BootMode::Ipxe => Box::new(IpxeEspStrategy::new(state_store)),
    }
}

fn cmd_plan_ipxe(
    efi_path: PathBuf,
    staging: PathBuf,
    keep_rescue: bool,
    state_store: StateStore,
    json: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let host = LinuxHost::new().snapshot()?;
    let strategy = IpxeEspStrategy::new(state_store);
    let plan = strategy.plan_ipxe(&host, &efi_path, &staging, keep_rescue, true)?;

    if json {
        println!("{}", serde_json::to_string_pretty(&plan)?);
        return Ok(());
    }
    print_plan(&plan);
    Ok(())
}

fn cmd_prepare_ipxe(
    efi_path: PathBuf,
    staging: PathBuf,
    keep_rescue: bool,
    dry_run: bool,
    yes: bool,
    state_store: StateStore,
    json: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let host = LinuxHost::new().snapshot()?;
    let state_path = state_store.path().to_path_buf();
    let strategy = IpxeEspStrategy::new(state_store);
    let plan = strategy.plan_ipxe(&host, &efi_path, &staging, keep_rescue, dry_run)?;
    execute_prepared_plan(&strategy, plan, state_path, dry_run, yes, json)
}

fn cmd_plan(
    iso_path: PathBuf,
    mode: BootMode,
    staging: Option<PathBuf>,
    keep_rescue: bool,
    state_store: StateStore,
    json: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let image = IsoInspector::new().inspect(&iso_path)?;
    let host = LinuxHost::new().snapshot()?;
    let strategy = build_strategy(mode, state_store);
    let plan = strategy.plan(
        &host,
        &PlanRequest {
            image,
            staging_target: staging,
            keep_rescue,
            dry_run: true,
        },
    )?;

    if json {
        println!("{}", serde_json::to_string_pretty(&plan)?);
        return Ok(());
    }

    print_plan(&plan);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn cmd_prepare(
    iso_path: PathBuf,
    mode: BootMode,
    staging: Option<PathBuf>,
    keep_rescue: bool,
    dry_run: bool,
    yes: bool,
    state_store: StateStore,
    json: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let image = IsoInspector::new().inspect(&iso_path)?;
    let host = LinuxHost::new().snapshot()?;
    let state_path = state_store.path().to_path_buf();
    let strategy = build_strategy(mode, state_store);
    let plan = strategy.plan(
        &host,
        &PlanRequest {
            image,
            staging_target: staging,
            keep_rescue,
            dry_run,
        },
    )?;
    execute_prepared_plan(strategy.as_ref(), plan, state_path, dry_run, yes, json)
}

fn execute_prepared_plan(
    strategy: &dyn BootStrategy,
    plan: ExecutionPlan,
    state_path: PathBuf,
    dry_run: bool,
    yes: bool,
    json: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    if dry_run {
        if json {
            println!("{}", serde_json::to_string_pretty(&plan)?);
        } else {
            print_plan(&plan);
            println!(
                "\nDry run complete — zero files, kexec buffers, or UEFI variables were modified."
            );
        }
        return Ok(());
    }

    if !yes {
        if json {
            return Err(
                "refusing interactive confirmation with `--json`; pass `--yes` or `--dry-run`"
                    .into(),
            );
        }
        print_plan(&plan);
        if !confirm_action("Type 'yes' to apply this plan")? {
            println!("Aborted — nothing was modified.");
            return Ok(());
        }
    }

    let mut progress = CliProgress;
    let state = strategy.apply(&plan, &mut progress)?;
    let verification = strategy.verify(&state)?;

    if json {
        let payload = serde_json::json!({
            "state": state,
            "verification": verification,
        });
        println!("{}", serde_json::to_string_pretty(&payload)?);
        if !verification.ok {
            return Err("post-apply verification reported failures".into());
        }
        return Ok(());
    }

    println!("\nPrepared successfully!\n");
    if let Some(bootnum) = &state.efi_boot_num {
        println!(
            "UEFI entry:     Boot{bootnum} ({})",
            state.efi_label.as_deref().unwrap_or("ramboot")
        );
    }
    if let Some(dir) = &state.staging_dir {
        println!("Workdir:        {dir}");
    }
    println!("State manifest: {}", state_path.display());

    println!("\nVerification:");
    for line in &verification.details {
        println!("  {line}");
    }

    if !verification.ok {
        return Err("post-apply verification reported failures".into());
    }

    match state.mode {
        BootMode::Guided => println!(
            "\nNext steps:\n\
             - Reboot when ready: UEFI BootNext will launch the live OS into RAM ONCE.\n\
             - Your BootOrder was NOT modified; a normal reboot afterwards returns to your old OS.\n\
             - To cancel and revert before rebooting, run: `sudo ramboot undo`"
        ),
        BootMode::Kexec => println!(
            "\nNext steps:\n\
             - Jump into the live OS cleanly: `sudo systemctl kexec` (recommended)\n\
             - Or jump immediately: `sudo kexec -e`\n\
             - To cancel and unload from RAM: `sudo ramboot undo`\n\
             - Note: a normal firmware reboot boots your current OS untouched."
        ),
        BootMode::Ipxe => println!(
            "\nNext steps:\n\
             - Connect wired Ethernet if not already connected.\n\
             - Reboot when ready: UEFI BootNext launches iPXE / netboot.xyz ONCE.\n\
             - Your BootOrder was NOT modified; a normal reboot afterwards returns to your old OS.\n\
             - To cancel and revert before rebooting, run: `sudo ramboot cancel`"
        ),
    }
    Ok(())
}

fn cmd_status(
    state_store: StateStore,
    verify: bool,
    json: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let Some(state) = state_store.load()? else {
        if json {
            println!("{}", serde_json::json!({ "active": false }));
        } else {
            println!(
                "No active ramboot state found at `{}`.",
                state_store.path().display()
            );
        }
        return Ok(());
    };

    let state_path = state_store.path().to_path_buf();
    let verification = if verify {
        let strategy = build_strategy(state.mode, state_store);
        Some(strategy.verify(&state)?)
    } else {
        None
    };

    if json {
        let payload = serde_json::json!({
            "active": true,
            "state": state,
            "verification": verification,
        });
        println!("{}", serde_json::to_string_pretty(&payload)?);
        return Ok(());
    }

    println!("Active ramboot state:\n");
    println!("Manifest:       {}", state_path.display());
    println!("Mode:           {}", state.mode.label());
    println!("Source image:   {}", state.source_image);
    if let Some(dir) = &state.staging_dir {
        println!("Workdir:        {dir}");
    }
    println!("Staged files:   {}", state.staged_files.len());
    if let Some(bootnum) = &state.efi_boot_num {
        println!(
            "UEFI entry:     Boot{bootnum} ({})",
            state.efi_label.as_deref().unwrap_or("ramboot")
        );
    }
    if matches!(state.mode, BootMode::Guided | BootMode::Ipxe) {
        println!("BootNext armed: {}", state.boot_next_armed);
        println!("Keep rescue:    {}", state.keep_rescue);
    }

    if let Some(report) = verification {
        println!(
            "\nVerification ({}):",
            if report.ok { "OK" } else { "FAILED" }
        );
        for line in &report.details {
            println!("  {line}");
        }
        if !report.ok {
            return Err("verification reported failures".into());
        }
    }
    Ok(())
}

fn cmd_undo(
    state_store: StateStore,
    yes: bool,
    json: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let Some(state) = state_store.load()? else {
        if json {
            println!(
                "{}",
                serde_json::json!({ "undone": false, "reason": "no active state" })
            );
        } else {
            println!(
                "No active ramboot state found at `{}` — nothing to undo.",
                state_store.path().display()
            );
        }
        return Ok(());
    };

    if !yes {
        if json {
            return Err("refusing interactive confirmation with `--json`; pass `--yes`".into());
        }
        println!("This will undo the active ramboot preparation:\n");
        if state.mode == BootMode::Kexec {
            println!("  - Unload the staged kexec kernel from RAM (`kexec -u`)");
        }
        if let Some(bootnum) = &state.efi_boot_num {
            println!("  - Clear BootNext if it still points to Boot{bootnum}");
            println!("  - Delete UEFI entry Boot{bootnum}");
        }
        if let Some(dir) = &state.staging_dir {
            println!(
                "  - Remove {} staged file(s) inside `{dir}`",
                state.staged_files.len()
            );
        }
        println!("  - Remove manifest `{}`", state_store.path().display());
        if !confirm_action("\nType 'yes' to undo")? {
            println!("Aborted — nothing was modified.");
            return Ok(());
        }
    }

    let mode = state.mode;
    let strategy = build_strategy(mode, state_store);
    strategy.undo(&state)?;

    if json {
        println!("{}", serde_json::json!({ "undone": true }));
    } else {
        match mode {
            BootMode::Guided | BootMode::Ipxe => println!(
                "Undo complete — UEFI entry, BootNext (if matching), staged files, and manifest removed."
            ),
            BootMode::Kexec => println!(
                "Undo complete — kexec buffer unloaded, temporary files removed, and manifest removed."
            ),
        }
    }
    Ok(())
}

fn cmd_cleanup(
    state_store: StateStore,
    force: bool,
    yes: bool,
    json: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let host = LinuxHost::new().snapshot()?;
    let discovery = discover_cleanup(&host, &state_store);

    let nothing_found = discovery.active_manifest.is_none()
        && discovery.staged_manifests.is_empty()
        && discovery.orphan_efi_entries.is_empty();

    if nothing_found {
        if json {
            println!(
                "{}",
                serde_json::json!({ "cleaned": false, "reason": "nothing to clean up" })
            );
        } else {
            println!("No active state, staged ESP manifests, or orphan ramboot EFI entries found.");
        }
        return Ok(());
    }

    // Fail fast on `--keep-rescue` before prompting the user for confirmation.
    if !force {
        let rescue_blocked = discovery
            .active_manifest
            .iter()
            .chain(discovery.staged_manifests.iter())
            .any(|m| m.state.keep_rescue);
        if rescue_blocked {
            return Err(
                "one or more entries are marked `--keep-rescue`; verify your new OS boots cleanly, then re-run with `--force`"
                    .into(),
            );
        }
    }

    if !yes {
        if json {
            return Err("refusing interactive confirmation with `--json`; pass `--yes`".into());
        }
        println!("Cleanup plan:\n");
        if let Some(active) = &discovery.active_manifest {
            println!(
                "  - Active manifest `{}` ({}{})",
                active.manifest_path,
                active.state.mode.label(),
                if active.state.keep_rescue {
                    ", rescue-marked"
                } else {
                    ""
                }
            );
        }
        for m in &discovery.staged_manifests {
            println!(
                "  - Discovered staged manifest `{}` ({}{})",
                m.manifest_path,
                m.state.mode.label(),
                if m.state.keep_rescue {
                    ", rescue-marked"
                } else {
                    ""
                }
            );
        }
        for e in &discovery.orphan_efi_entries {
            println!("  - Orphan UEFI entry Boot{} ({})", e.boot_num, e.label);
        }
        if !confirm_action("\nType 'yes' to remove these ramboot resources")? {
            println!("Aborted — nothing was modified.");
            return Ok(());
        }
    }

    let mut cleaned_manifests = 0usize;
    let mut cleaned_orphans = 0usize;

    if let Some(active) = &discovery.active_manifest {
        cleanup_manifest(&active.state, state_store.clone(), force)?;
        cleaned_manifests += 1;
    }
    for m in &discovery.staged_manifests {
        cleanup_manifest(&m.state, state_store.clone(), force)?;
        cleaned_manifests += 1;
    }
    for e in &discovery.orphan_efi_entries {
        delete_orphan_efi_entry(e, &SystemRunner)?;
        cleaned_orphans += 1;
    }

    if json {
        println!(
            "{}",
            serde_json::json!({
                "cleaned": true,
                "manifests_removed": cleaned_manifests,
                "orphan_efi_entries_removed": cleaned_orphans,
            })
        );
    } else {
        println!(
            "Cleanup complete — removed {cleaned_manifests} manifest(s) and {cleaned_orphans} orphan EFI entry(ies)."
        );
    }
    Ok(())
}

fn print_plan(plan: &ExecutionPlan) {
    println!(
        "ramboot plan ({}{})\n",
        plan.mode.label(),
        if plan.dry_run { " — DRY RUN" } else { "" }
    );
    println!("Source image:   {}", plan.image_path);
    match plan.mode {
        BootMode::Guided | BootMode::Ipxe => {
            if let (Some(root), Some(fs)) = (&plan.staging_root, &plan.staging_fstype) {
                println!("Staging mount:  {root} ({fs})");
            }
            if let Some(dir) = &plan.staging_dir {
                println!("Staging dir:    {dir}");
            }
            if let (Some(req), Some(avail)) = (
                plan.staging_space_required_bytes,
                plan.staging_space_available_bytes,
            ) {
                let headroom_label = if plan.mode == BootMode::Ipxe {
                    "16 MiB"
                } else {
                    "64 MiB"
                };
                if plan.mode == BootMode::Ipxe {
                    println!(
                        "Disk space:     {:.2} MiB required (incl. {headroom_label} headroom) / {:.2} GiB available",
                        mib(req),
                        gib(avail)
                    );
                } else {
                    println!(
                        "Disk space:     {:.2} GiB required (incl. {headroom_label} headroom) / {:.2} GiB available",
                        gib(req),
                        gib(avail)
                    );
                }
            }
            if let (Some(disk), Some(part)) = (&plan.efi_disk, plan.efi_part_number) {
                println!("EFI target:     {disk} partition {part}");
            }
            if let Some(loader) = &plan.efi_loader_path {
                println!("EFI loader:     {loader}");
            }
            if let Some(label) = &plan.efi_label {
                println!("EFI label:      {label}");
            }
        }
        BootMode::Kexec => {
            if let Some(fs) = &plan.staging_fstype {
                println!("ISO filesystem: {fs}");
            }
            if let Some(dir) = &plan.staging_dir {
                println!("Temp workdir:   {dir} (kernel + initrd only)");
            }
            if let Some(req) = plan.staging_space_required_bytes {
                let avail_str = plan
                    .staging_space_available_bytes
                    .map(|a| format!("{:.2} GiB available", gib(a)))
                    .unwrap_or_else(|| "unknown".into());
                println!(
                    "Temp space:     {:.1} MiB required (incl. 32 MiB headroom) / {avail_str}",
                    mib(req)
                );
            }
        }
    }
    if !plan.cmdline.is_empty() {
        println!("Cmdline:        {}", plan.cmdline);
    }

    if !plan.warnings.is_empty() {
        println!("\nWarnings:");
        for w in &plan.warnings {
            println!("  [WARN] {w}");
        }
    }

    let files_header = match plan.mode {
        BootMode::Guided | BootMode::Ipxe => "Files to stage",
        BootMode::Kexec => "Boot files to extract",
    };
    println!("\n{files_header} ({}):", plan.staged_entries.len());
    for entry in &plan.staged_entries {
        match plan.mode {
            BootMode::Guided => {
                println!(
                    "  - {} ({:.2} GiB)",
                    entry.dest_relative,
                    gib(entry.size_bytes)
                );
            }
            BootMode::Kexec | BootMode::Ipxe => {
                println!(
                    "  - {} ({:.2} MiB)",
                    entry.dest_relative,
                    mib(entry.size_bytes)
                );
            }
        }
    }

    println!("\nSteps:");
    for (i, step) in plan.steps.iter().enumerate() {
        let marker = if step.destructive { "!" } else { " " };
        println!("  {}. [{marker}] {}", i + 1, step.description);
    }
}

fn confirm_action(prompt: &str) -> Result<bool, Box<dyn std::error::Error>> {
    print!("{prompt}: ");
    io::stdout().flush()?;
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    Ok(line.trim().eq_ignore_ascii_case("yes"))
}

fn print_mode(mode: &ModeReadiness) {
    let status = if mode.ready { "READY" } else { "BLOCKED" };
    println!("\n{} — [{status}]", mode.mode.label());
    for f in &mode.findings {
        print_finding(f);
    }
}

fn print_finding(f: &CheckFinding) {
    let tag = match f.severity {
        CheckSeverity::Ok => "OK",
        CheckSeverity::Warning => "WARN",
        CheckSeverity::Blocker => "BLOCK",
    };
    println!("  [{tag}] {}", f.message);
    if let Some(hint) = &f.hint {
        println!("        hint: {hint}");
    }
}

fn mib(bytes: u64) -> f64 {
    bytes as f64 / (1024.0 * 1024.0)
}

fn gib(bytes: u64) -> f64 {
    bytes as f64 / (1024.0 * 1024.0 * 1024.0)
}

fn print_help() {
    println!(
        "ramboot {} — USB-less OS installer toolkit (V2 iPXE + V1 Guided/kexec)\n\
         \n\
         USAGE:\n\
           ramboot                                   (launches interactive TUI in a TTY)\n\
           ramboot tui [--state <path>]\n\
           ramboot doctor [--json]\n\
           ramboot inspect <iso-or-dir> [--verbose] [--json]\n\
           ramboot plan <iso-or-dir> --mode <guided|kexec> [--staging <path> | --workdir <path>] [--keep-rescue] [--state <path>] [--json]\n\
           ramboot plan --mode ipxe --efi <path> --staging <esp-mount> [--keep-rescue] [--state <path>] [--json]\n\
           ramboot prepare <iso-or-dir> --mode <guided|kexec> [--staging <path> | --workdir <path>] [--dry-run] [--keep-rescue] [--yes] [--state <path>] [--json]\n\
           ramboot prepare --mode ipxe --efi <path> --staging <esp-mount> [--dry-run] [--keep-rescue] [--yes] [--state <path>] [--json]\n\
           ramboot status [--verify] [--state <path>] [--json]\n\
           ramboot undo [--yes] [--state <path>] [--json]\n\
           ramboot cancel [--yes] [--state <path>] [--json]  (alias for `undo`)\n\
           ramboot cleanup [--force] [--yes] [--state <path>] [--json]\n\
           ramboot help\n\
           ramboot --version\n\
         \n\
         NOTES:\n\
           - Guided mode uses `efibootmgr --create-only` + one-shot `BootNext` (never edits BootOrder).\n\
           - kexec mode extracts only kernel + initrd into `{DEFAULT_KEXEC_WORKDIR}/ramboot/<slug>` and runs `kexec -l` (never reboots automatically).\n\
           - iPXE mode stages a ~1 MiB EFI netboot loader (e.g. `netboot.xyz.efi`) onto a small ESP — bypasses FAT32 4 GiB limits.\n\
           - `cleanup` discovers portable manifests on FAT32/ESP and orphan `ramboot (` EFI entries after a clean OS install.\n\
           - Always preview first with `ramboot plan` or `ramboot prepare --dry-run`.",
        env!("CARGO_PKG_VERSION")
    );
}
