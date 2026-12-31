//! Pure-Rust zero-dependency interactive TUI wizard.
//!
//! Uses ANSI escape codes and `stty` raw mode behind a `Drop` guard so the
//! user's terminal is always restored cleanly on exit, abort, or error.

use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

use ramboot_core::{
    BootMode, BootStrategy, CheckSeverity, DEFAULT_KEXEC_WORKDIR, EfiBootNextStrategy,
    ExecutionPlan, HostAdapter, HostSnapshot, ImageDescriptor, ImageInspector, IpxeEspStrategy,
    IsoInspector, KexecStrategy, LinuxHost, PlanRequest, PreflightChecker, ProgressSink,
    StateStore, cleanup_manifest, delete_orphan_efi_entry, discover_cleanup, is_fat_filesystem,
};

struct TuiProgress {
    lines: Vec<String>,
}

impl TuiProgress {
    fn new() -> Self {
        Self { lines: Vec::new() }
    }
}

impl ProgressSink for TuiProgress {
    fn on_step(&mut self, index: usize, total: usize, message: &str) {
        let line = format!("[{index}/{total}] {message}");
        let mut out = io::stdout();
        let _ = writeln!(out, "  {line}");
        let _ = out.flush();
        self.lines.push(line);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Key {
    Up,
    Down,
    Enter,
    Back,
    Quit,
    Refresh,
    Other,
}

/// Decodes a single raw terminal byte sequence into a navigation key.
pub fn decode_key(buf: &[u8]) -> Key {
    match buf {
        [b'\r'] | [b'\n'] => Key::Enter,
        [b'k'] | [b'K'] => Key::Up,
        [b'j'] | [b'J'] => Key::Down,
        [b'q'] | [b'Q'] | [3] => Key::Quit,
        [b'b'] | [b'B'] | [0x1b] => Key::Back,
        [b'r'] | [b'R'] => Key::Refresh,
        [0x1b, b'[', b'A'] | [0x1b, b'O', b'A'] => Key::Up,
        [0x1b, b'[', b'B'] | [0x1b, b'O', b'B'] => Key::Down,
        _ => Key::Other,
    }
}

struct Palette {
    color: bool,
}

impl Palette {
    fn auto() -> Self {
        let no_color = std::env::var_os("NO_COLOR").is_some();
        Self { color: !no_color }
    }

    fn wrap(&self, code: &str, text: &str) -> String {
        if self.color {
            format!("\x1b[{code}m{text}\x1b[0m")
        } else {
            text.to_string()
        }
    }

    fn title(&self, s: &str) -> String {
        self.wrap("1;36", s)
    }
    fn ok(&self, s: &str) -> String {
        self.wrap("32", s)
    }
    fn warn(&self, s: &str) -> String {
        self.wrap("33", s)
    }
    fn err(&self, s: &str) -> String {
        self.wrap("31", s)
    }
    fn dim(&self, s: &str) -> String {
        self.wrap("2", s)
    }
    fn sel(&self, s: &str) -> String {
        self.wrap("1;30;46", s)
    }
}

struct RawModeGuard {
    saved: Option<String>,
}

impl RawModeGuard {
    fn enter() -> io::Result<Self> {
        let saved = Command::new("stty")
            .arg("-g")
            .stdin(std::process::Stdio::inherit())
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string());

        let status = Command::new("stty")
            .args(["-echo", "-icanon", "min", "1", "time", "0"])
            .stdin(std::process::Stdio::inherit())
            .status()?;
        if !status.success() {
            return Err(io::Error::other(
                "failed to enable raw terminal mode via stty",
            ));
        }

        let mut out = io::stdout();
        write!(out, "\x1b[?25l")?;
        out.flush()?;
        Ok(Self { saved })
    }

    fn suspend_for_input<F, T>(&self, f: F) -> io::Result<T>
    where
        F: FnOnce() -> io::Result<T>,
    {
        self.restore_mode();
        let res = f();
        let _ = Command::new("stty")
            .args(["-echo", "-icanon", "min", "1", "time", "0"])
            .stdin(std::process::Stdio::inherit())
            .status();
        let mut out = io::stdout();
        let _ = write!(out, "\x1b[?25l");
        let _ = out.flush();
        res
    }

    fn restore_mode(&self) {
        if let Some(saved) = &self.saved {
            let _ = Command::new("stty")
                .arg(saved)
                .stdin(std::process::Stdio::inherit())
                .status();
        } else {
            let _ = Command::new("stty")
                .arg("sane")
                .stdin(std::process::Stdio::inherit())
                .status();
        }
        let mut out = io::stdout();
        let _ = write!(out, "\x1b[?25h");
        let _ = out.flush();
    }
}

impl Drop for RawModeGuard {
    fn drop(&mut self) {
        self.restore_mode();
    }
}

pub fn run_tui(state_store: StateStore) -> Result<(), Box<dyn std::error::Error>> {
    let pal = Palette::auto();
    let guard = RawModeGuard::enter()?;

    loop {
        let host = LinuxHost::new().snapshot()?;
        let doctor = PreflightChecker::new().doctor(&host);
        let discovery = discover_cleanup(&host, &state_store);
        let has_cleanup = discovery.active_manifest.is_some()
            || !discovery.staged_manifests.is_empty()
            || !discovery.orphan_efi_entries.is_empty();

        let mut items = vec![
            "Start OS Install Wizard (ISO -> RAM boot)".to_string(),
            "Run Host Doctor".to_string(),
        ];
        if has_cleanup {
            items.push("Manage Active State / Cleanup".to_string());
        }
        items.push("Quit".to_string());

        let header = render_home_header(
            &pal,
            &host,
            &doctor.guided.ready,
            &doctor.kexec.ready,
            has_cleanup,
        );
        let Some(choice) = select_menu(
            &guard,
            &pal,
            "ramboot — USB-less OS Installer",
            &header,
            &items,
        )?
        else {
            break;
        };

        let label = items[choice].as_str();
        if label.starts_with("Start OS Install") {
            run_install_wizard(&guard, &pal, &host, &state_store)?;
        } else if label.starts_with("Run Host Doctor") {
            show_doctor(&guard, &pal, &host)?;
        } else if label.starts_with("Manage Active") {
            run_cleanup_menu(&guard, &pal, &host, &state_store)?;
        } else {
            break;
        }
    }

    clear_screen();
    Ok(())
}

fn render_home_header(
    pal: &Palette,
    host: &HostSnapshot,
    guided_ready: &bool,
    kexec_ready: &bool,
    has_cleanup: bool,
) -> String {
    let guided_tag = if *guided_ready {
        pal.ok("READY")
    } else {
        pal.err("BLOCKED")
    };
    let kexec_tag = if *kexec_ready {
        pal.ok("READY")
    } else {
        pal.err("BLOCKED")
    };
    let active_line = if has_cleanup {
        pal.warn("  Active / leftover ramboot resources detected.")
    } else {
        pal.dim("  No active ramboot state.")
    };
    format!(
        "  Host: {} / {} (kernel {})  |  RAM: {:.1} GiB total / {:.1} GiB avail\n\
         \x20 Mode: Guided [{}]  |  kexec [{}]\n\
         {active_line}",
        host.os,
        host.arch,
        host.kernel_release.as_deref().unwrap_or("unknown"),
        gib(host.memory.total_bytes),
        gib(host.memory.available_bytes),
        guided_tag,
        kexec_tag,
    )
}

fn show_doctor(
    guard: &RawModeGuard,
    pal: &Palette,
    host: &HostSnapshot,
) -> Result<(), Box<dyn std::error::Error>> {
    let report = PreflightChecker::new().doctor(host);
    clear_screen();
    println!("{}", pal.title("ramboot — Host Doctor (read-only)"));
    println!(
        "{}",
        pal.dim("────────────────────────────────────────────────────────────")
    );
    println!(
        "  Host:     {} / {} (kernel {})",
        host.os,
        host.arch,
        host.kernel_release.as_deref().unwrap_or("unknown")
    );
    println!("  Firmware: {:?}", host.firmware);
    println!(
        "  Security: Secure Boot {:?}, Lockdown {:?}",
        host.secure_boot, host.lockdown
    );
    println!(
        "  Memory:   {:.1} GiB total / {:.1} GiB available",
        gib(host.memory.total_bytes),
        gib(host.memory.available_bytes)
    );
    if let Some(root) = &host.root_mount {
        println!("  Root FS:  {} ({})", root.fstype, root.source);
    }

    for mode in [&report.guided, &report.kexec] {
        let status = if mode.ready {
            pal.ok("READY")
        } else {
            pal.err("BLOCKED")
        };
        println!("\n  {} — [{status}]", mode.mode.label());
        for f in &mode.findings {
            let tag = match f.severity {
                CheckSeverity::Ok => pal.ok("OK"),
                CheckSeverity::Warning => pal.warn("WARN"),
                CheckSeverity::Blocker => pal.err("BLOCK"),
            };
            println!("    [{tag}] {}", f.message);
        }
    }

    println!("\n  Partitions:");
    for p in &host.partitions {
        println!(
            "    {:<16} {:>7.1} GiB  {:<8} {}",
            p.path,
            gib(p.size_bytes),
            p.fstype.as_deref().unwrap_or("-"),
            p.mount_point.as_deref().unwrap_or("")
        );
    }

    wait_any_key(guard, pal);
    Ok(())
}

fn run_install_wizard(
    guard: &RawModeGuard,
    pal: &Palette,
    host: &HostSnapshot,
    state_store: &StateStore,
) -> Result<(), Box<dyn std::error::Error>> {
    // Step 1: Pick ISO.
    let Some(iso_path) = pick_iso(guard, pal)? else {
        return Ok(());
    };

    // Step 2: Inspect ISO.
    let image = match IsoInspector::new().inspect(&iso_path) {
        Ok(img) => img,
        Err(err) => {
            show_message(guard, pal, "Inspection Failed", &format!("{err}"), true);
            return Ok(());
        }
    };

    let compat = PreflightChecker::new().evaluate_image(host, image.clone());
    let mut mode_header =
        format_image_summary(pal, &image, &compat.guided.ready, &compat.kexec.ready);

    // Surface key caveats early (before users spend time picking targets).
    let mut early_notes = Vec::new();
    for f in compat
        .guided
        .findings
        .iter()
        .chain(compat.kexec.findings.iter())
        .filter(|f| f.severity == CheckSeverity::Warning)
    {
        if !early_notes.contains(&f.message) {
            early_notes.push(f.message.clone());
        }
    }
    if host
        .root_mount
        .as_ref()
        .is_some_and(|r| r.fstype.eq_ignore_ascii_case("btrfs"))
        && compat.kexec.ready
    {
        early_notes.push(
            "Root filesystem is `btrfs`; verify target distro initramfs supports btrfs loopback for kexec."
                .to_string(),
        );
    }
    if !early_notes.is_empty() {
        mode_header.push_str(&format!("\n  {}", pal.warn("Heads-up:")));
        for note in early_notes {
            mode_header.push_str(&format!("\n    - {note}"));
        }
    }

    // Step 3: Pick mode.
    let guided_item = format!(
        "Guided (UEFI BootNext + RAM copy) [{}]",
        if compat.guided.ready {
            "READY"
        } else {
            "BLOCKED"
        }
    );
    let kexec_item = format!(
        "Minimal Disk Touch (kexec loopback) [{}]",
        if compat.kexec.ready {
            "READY"
        } else {
            "BLOCKED"
        }
    );
    let mode_items = vec![guided_item, kexec_item, "Back".to_string()];

    let Some(mode_idx) = select_menu(
        guard,
        pal,
        "Step 2/4 — Select Boot Mode",
        &mode_header,
        &mode_items,
    )?
    else {
        return Ok(());
    };

    let mode = match mode_idx {
        0 => {
            if !compat.guided.ready {
                let msg = compat
                    .guided
                    .findings
                    .iter()
                    .filter(|f| f.severity == CheckSeverity::Blocker)
                    .map(|f| format!("- {}", f.message))
                    .collect::<Vec<_>>()
                    .join("\n");
                show_message(guard, pal, "Guided Mode Blocked", &msg, true);
                return Ok(());
            }
            BootMode::Guided
        }
        1 => {
            if !compat.kexec.ready {
                let msg = compat
                    .kexec
                    .findings
                    .iter()
                    .filter(|f| f.severity == CheckSeverity::Blocker)
                    .map(|f| format!("- {}", f.message))
                    .collect::<Vec<_>>()
                    .join("\n");
                show_message(guard, pal, "kexec Mode Blocked", &msg, true);
                return Ok(());
            }
            BootMode::Kexec
        }
        _ => return Ok(()),
    };

    // Step 4: Target options.
    let (staging_target, keep_rescue) = match mode {
        BootMode::Guided => {
            let Some(opts) = pick_guided_target(guard, pal, host)? else {
                return Ok(());
            };
            (Some(opts.0), opts.1)
        }
        BootMode::Kexec => {
            let items = vec![
                format!("Default tmpfs workdir ({DEFAULT_KEXEC_WORKDIR}/ramboot/<slug>)"),
                "Enter custom workdir...".to_string(),
                "Back".to_string(),
            ];
            let Some(idx) = select_menu(
                guard,
                pal,
                "Step 3/4 — Choose Temporary kexec Workdir",
                "  Only kernel + initrd are extracted here.",
                &items,
            )?
            else {
                return Ok(());
            };
            match idx {
                0 => (None, false),
                1 => {
                    let Some(custom) = prompt_line(guard, pal, "Workdir root path")? else {
                        return Ok(());
                    };
                    (Some(PathBuf::from(custom)), false)
                }
                _ => return Ok(()),
            }
        }
        BootMode::Ipxe => {
            show_message(
                guard,
                pal,
                "iPXE Mode",
                "Use CLI: `ramboot prepare --mode ipxe --efi <netboot.xyz.efi> --staging /boot`",
                false,
            );
            return Ok(());
        }
    };

    // Step 5: Plan preview + confirm / dry-run.
    let strategy: Box<dyn BootStrategy> = match mode {
        BootMode::Guided => Box::new(EfiBootNextStrategy::new(state_store.clone())),
        BootMode::Kexec => Box::new(KexecStrategy::new(state_store.clone())),
        BootMode::Ipxe => Box::new(IpxeEspStrategy::new(state_store.clone())),
    };

    let plan = match strategy.plan(
        host,
        &PlanRequest {
            image,
            staging_target,
            keep_rescue,
            dry_run: true,
        },
    ) {
        Ok(p) => p,
        Err(err) => {
            show_message(guard, pal, "Plan Blocked", &format!("{err}"), true);
            return Ok(());
        }
    };

    let plan_text = format_plan_summary(pal, &plan);
    let actions = vec![
        "Finish as Dry Run (make NO changes)".to_string(),
        "Apply Plan Now (requires typing 'yes')".to_string(),
        "Back".to_string(),
    ];
    let Some(action_idx) = select_menu(
        guard,
        pal,
        "Step 4/4 — Review Execution Plan",
        &plan_text,
        &actions,
    )?
    else {
        return Ok(());
    };

    match action_idx {
        0 => {
            show_message(
                guard,
                pal,
                "Dry Run Complete",
                "Zero files, kexec buffers, or UEFI variables were modified.",
                false,
            );
        }
        1 => {
            let Some(confirm) = prompt_line(guard, pal, "Type 'yes' to apply this plan")? else {
                return Ok(());
            };
            if !confirm.eq_ignore_ascii_case("yes") {
                show_message(guard, pal, "Aborted", "Nothing was modified.", false);
                return Ok(());
            }
            let mut apply_plan = plan;
            apply_plan.dry_run = false;
            clear_screen();
            println!("{}\n", pal.title("Applying Plan..."));
            let mut progress = TuiProgress::new();
            match strategy.apply(&apply_plan, &mut progress) {
                Ok(state) => {
                    let report = strategy.verify(&state);
                    let mut summary_lines = Vec::new();
                    let verify_ok = match &report {
                        Ok(r) => {
                            if r.ok {
                                summary_lines.push(format!(
                                    "  {}",
                                    pal.ok("Prepared & verified successfully!")
                                ));
                            } else {
                                summary_lines.push(format!(
                                    "  {}",
                                    pal.warn("Prepared, but verification reported issues:")
                                ));
                            }
                            for line in &r.details {
                                summary_lines.push(format!("    {line}"));
                            }
                            r.ok
                        }
                        Err(e) => {
                            summary_lines.push(format!("  {} {e}", pal.err("Verification error:")));
                            false
                        }
                    };
                    if state.mode == BootMode::Kexec {
                        summary_lines.push(
                            "\n  Jump when ready: sudo systemctl kexec  (ramboot NEVER reboots automatically)."
                                .to_string(),
                        );
                    } else {
                        summary_lines.push(
                            "\n  Reboot when ready: BootNext runs ONCE and BootOrder is untouched."
                                .to_string(),
                        );
                    }

                    let post_actions = if verify_ok {
                        vec![
                            "Keep Prepared & Exit (do NOT reboot now)".to_string(),
                            "Cancel & Undo Now (revert everything immediately)".to_string(),
                        ]
                    } else {
                        vec![
                            "Cancel & Undo Now (recommended — revert everything)".to_string(),
                            "Keep Prepared & Exit anyway".to_string(),
                        ]
                    };

                    let header = summary_lines.join("\n");
                    if let Some(post_idx) = select_menu(
                        guard,
                        pal,
                        "Preparation Complete — Next Action",
                        &header,
                        &post_actions,
                    )? {
                        let wants_cancel = if verify_ok {
                            post_idx == 1
                        } else {
                            post_idx == 0
                        };
                        if wants_cancel {
                            match strategy.undo(&state) {
                                Ok(()) => show_message(
                                    guard,
                                    pal,
                                    "Cancelled & Reverted",
                                    "All staged files, boot entries / kexec buffers, and manifests were removed.",
                                    false,
                                ),
                                Err(e) => show_message(
                                    guard,
                                    pal,
                                    "Undo Failed",
                                    &format!("{e}\nYou can retry manually with: sudo ramboot undo"),
                                    true,
                                ),
                            }
                        }
                    }
                    return Ok(());
                }
                Err(err) => {
                    println!("\n{} {err}", pal.err("Apply failed (rolled back):"));
                    wait_any_key(guard, pal);
                }
            }
        }
        _ => {}
    }

    Ok(())
}

fn pick_iso(
    guard: &RawModeGuard,
    pal: &Palette,
) -> Result<Option<PathBuf>, Box<dyn std::error::Error>> {
    let found = scan_iso_files();
    let mut items: Vec<String> = found
        .iter()
        .map(|(p, sz)| format!("{} ({:.2} GiB)", p.display(), gib(*sz)))
        .collect();
    items.push("Enter custom ISO or directory path...".to_string());
    items.push("Back".to_string());

    let header = if found.is_empty() {
        pal.dim("  No .iso files found in ~/Downloads, ~/ISOs, ~/Desktop, or current directory.")
    } else {
        format!("  Found {} ISO image(s):", found.len())
    };

    let Some(idx) = select_menu(guard, pal, "Step 1/4 — Select ISO Image", &header, &items)?
    else {
        return Ok(None);
    };

    if idx < found.len() {
        Ok(Some(found[idx].0.clone()))
    } else if idx == found.len() {
        let Some(raw) = prompt_line(guard, pal, "ISO or extracted directory path")? else {
            return Ok(None);
        };
        Ok(Some(expand_tilde(&raw)))
    } else {
        Ok(None)
    }
}

fn pick_guided_target(
    guard: &RawModeGuard,
    pal: &Palette,
    host: &HostSnapshot,
) -> Result<Option<(PathBuf, bool)>, Box<dyn std::error::Error>> {
    let fat_mounts: Vec<_> = host
        .partitions
        .iter()
        .filter(|p| p.fstype.as_deref().is_some_and(is_fat_filesystem))
        .filter_map(|p| p.mount_point.clone())
        .collect();

    let mut items: Vec<String> = fat_mounts
        .iter()
        .map(|mp| format!("Use FAT32 mount `{mp}`"))
        .collect();
    items.push("Enter custom staging mount path...".to_string());
    items.push("Back".to_string());

    let Some(idx) = select_menu(
        guard,
        pal,
        "Step 3/4 — Choose Guided Staging Partition",
        "  Files are staged under `<mount>/ramboot/<distro>-live/`.",
        &items,
    )?
    else {
        return Ok(None);
    };

    let path = if idx < fat_mounts.len() {
        PathBuf::from(&fat_mounts[idx])
    } else if idx == fat_mounts.len() {
        let Some(raw) = prompt_line(guard, pal, "Staging mount path")? else {
            return Ok(None);
        };
        expand_tilde(&raw)
    } else {
        return Ok(None);
    };

    let rescue_items = vec![
        "Standard one-shot BootNext (no rescue marker)".to_string(),
        "Keep Rescue Marker (writes RAMBOOT_RESCUE_README.txt)".to_string(),
        "Back".to_string(),
    ];
    let Some(r_idx) = select_menu(
        guard,
        pal,
        "Rescue Safety Option",
        "  `Keep Rescue` adds a warning README and requires `--force` on cleanup.",
        &rescue_items,
    )?
    else {
        return Ok(None);
    };

    match r_idx {
        0 => Ok(Some((path, false))),
        1 => Ok(Some((path, true))),
        _ => Ok(None),
    }
}

fn run_cleanup_menu(
    guard: &RawModeGuard,
    pal: &Palette,
    host: &HostSnapshot,
    state_store: &StateStore,
) -> Result<(), Box<dyn std::error::Error>> {
    let discovery = discover_cleanup(host, state_store);
    let mut items = Vec::new();
    let mut summary = Vec::new();

    if let Some(active) = &discovery.active_manifest {
        summary.push(format!(
            "  Active manifest: {} ({})",
            active.manifest_path,
            active.state.mode.label()
        ));
        items.push("Verify active state".to_string());
        items.push("Undo / cleanup active state".to_string());
    }
    for m in &discovery.staged_manifests {
        summary.push(format!("  Discovered ESP manifest: {}", m.manifest_path));
        items.push(format!("Cleanup staged manifest: {}", m.manifest_path));
    }
    for e in &discovery.orphan_efi_entries {
        summary.push(format!(
            "  Orphan UEFI entry: Boot{} ({})",
            e.boot_num, e.label
        ));
        items.push(format!(
            "Delete orphan EFI entry Boot{} ({})",
            e.boot_num, e.label
        ));
    }
    items.push("Back".to_string());

    let Some(idx) = select_menu(
        guard,
        pal,
        "Manage Active State / Post-Install Cleanup",
        &summary.join("\n"),
        &items,
    )?
    else {
        return Ok(());
    };

    let selected = &items[idx];
    if selected == "Verify active state" {
        if let Some(active) = discovery.active_manifest {
            let strategy: Box<dyn BootStrategy> = match active.state.mode {
                BootMode::Guided => Box::new(EfiBootNextStrategy::new(state_store.clone())),
                BootMode::Kexec => Box::new(KexecStrategy::new(state_store.clone())),
                BootMode::Ipxe => Box::new(IpxeEspStrategy::new(state_store.clone())),
            };
            match strategy.verify(&active.state) {
                Ok(report) => {
                    let body = report.details.join("\n");
                    show_message(
                        guard,
                        pal,
                        if report.ok {
                            "Verification OK"
                        } else {
                            "Verification Failed"
                        },
                        &body,
                        !report.ok,
                    );
                }
                Err(e) => show_message(guard, pal, "Verification Error", &format!("{e}"), true),
            }
        }
    } else if selected == "Undo / cleanup active state" {
        if let Some(active) = discovery.active_manifest {
            let force = active.state.keep_rescue;
            let prompt = if force {
                "Rescue-marked! Type 'yes' to force cleanup"
            } else {
                "Type 'yes' to undo and remove staged files"
            };
            if prompt_line(guard, pal, prompt)?.is_some_and(|s| s.eq_ignore_ascii_case("yes")) {
                match cleanup_manifest(&active.state, state_store.clone(), force) {
                    Ok(()) => show_message(
                        guard,
                        pal,
                        "Cleanup Complete",
                        "Active state reverted cleanly.",
                        false,
                    ),
                    Err(e) => show_message(guard, pal, "Cleanup Failed", &format!("{e}"), true),
                }
            }
        }
    } else if let Some(path) = selected.strip_prefix("Cleanup staged manifest: ") {
        if let Some(m) = discovery
            .staged_manifests
            .iter()
            .find(|m| m.manifest_path == path)
            && prompt_line(guard, pal, "Type 'yes' to cleanup staged manifest")?
                .is_some_and(|s| s.eq_ignore_ascii_case("yes"))
        {
            match cleanup_manifest(&m.state, state_store.clone(), m.state.keep_rescue) {
                Ok(()) => show_message(
                    guard,
                    pal,
                    "Cleanup Complete",
                    "Staged manifest removed cleanly.",
                    false,
                ),
                Err(e) => show_message(guard, pal, "Cleanup Failed", &format!("{e}"), true),
            }
        }
    } else if selected.starts_with("Delete orphan EFI entry ")
        && let Some(entry) = discovery
            .orphan_efi_entries
            .iter()
            .find(|e| selected.contains(&format!("Boot{}", e.boot_num)))
        && prompt_line(guard, pal, "Type 'yes' to delete this EFI entry")?
            .is_some_and(|s| s.eq_ignore_ascii_case("yes"))
    {
        match delete_orphan_efi_entry(entry, &ramboot_core::SystemRunner) {
            Ok(()) => show_message(
                guard,
                pal,
                "EFI Entry Removed",
                "Orphan ramboot entry deleted.",
                false,
            ),
            Err(e) => show_message(guard, pal, "Delete Failed", &format!("{e}"), true),
        }
    }

    Ok(())
}

fn format_image_summary(
    pal: &Palette,
    img: &ImageDescriptor,
    guided_ok: &bool,
    kexec_ok: &bool,
) -> String {
    format!(
        "  Image:   {} ({})\n\
         \x20 Size:    {:.2} GiB ISO | {:.2} GiB staged ({} payload layer(s))\n\
         \x20 RAM:     {:.2} GiB min / {:.2} GiB recommended\n\
         \x20 Ready:   Guided [{}]  |  kexec [{}]",
        img.source_path,
        img.distro.display_name(),
        gib(img.image_size_bytes),
        gib(img.total_staged_bytes),
        img.payload_files.len(),
        gib(img.min_ram_bytes),
        gib(img.recommended_ram_bytes),
        if *guided_ok {
            pal.ok("YES")
        } else {
            pal.err("NO")
        },
        if *kexec_ok {
            pal.ok("YES")
        } else {
            pal.err("NO")
        },
    )
}

fn format_plan_summary(pal: &Palette, plan: &ExecutionPlan) -> String {
    let mut lines = vec![
        format!("  Mode:    {}", plan.mode.label()),
        format!("  Source:  {}", plan.image_path),
    ];
    if let Some(dir) = &plan.staging_dir {
        lines.push(format!("  Target:  {dir}"));
    }
    lines.push(format!("  Cmdline: {}", plan.cmdline));
    if !plan.warnings.is_empty() {
        lines.push(format!(
            "  {} {}",
            pal.warn("Warnings:"),
            plan.warnings.len()
        ));
        for w in &plan.warnings {
            lines.push(format!("    - {w}"));
        }
    }
    lines.join("\n")
}

pub fn scan_iso_files() -> Vec<(PathBuf, u64)> {
    let mut dirs = Vec::new();
    if let Some(home) = std::env::var_os("HOME") {
        let h = PathBuf::from(home);
        dirs.push(h.join("Downloads"));
        dirs.push(h.join("ISOs"));
        dirs.push(h.join("Desktop"));
    }
    dirs.push(PathBuf::from("."));

    let mut found = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for dir in dirs {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let is_iso = path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("iso"));
            if !is_iso {
                continue;
            }
            let canonical = fs::canonicalize(&path).unwrap_or(path);
            if seen.insert(canonical.clone()) {
                let size = fs::metadata(&canonical).map(|m| m.len()).unwrap_or(0);
                found.push((canonical, size));
            }
        }
    }
    found.sort_by(|a, b| a.0.cmp(&b.0));
    found
}

fn expand_tilde(raw: &str) -> PathBuf {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("~/")
        && let Some(home) = std::env::var_os("HOME")
    {
        return PathBuf::from(home).join(rest);
    }
    Path::new(trimmed).to_path_buf()
}

fn select_menu(
    _guard: &RawModeGuard,
    pal: &Palette,
    title: &str,
    header: &str,
    items: &[String],
) -> io::Result<Option<usize>> {
    let mut selected = 0usize;
    loop {
        clear_screen();
        println!("{}", pal.title(title));
        println!(
            "{}",
            pal.dim("────────────────────────────────────────────────────────────")
        );
        if !header.is_empty() {
            println!("{header}\n");
        }
        for (i, item) in items.iter().enumerate() {
            if i == selected {
                println!("  {}", pal.sel(&format!(" > {item} ")));
            } else {
                println!("     {item}");
            }
        }
        println!(
            "\n{}",
            pal.dim("  [↑/↓ or j/k] Move   [Enter] Select   [b/Esc] Back   [q] Quit")
        );
        io::stdout().flush()?;

        match read_key()? {
            Key::Up => {
                if selected == 0 {
                    selected = items.len().saturating_sub(1);
                } else {
                    selected -= 1;
                }
            }
            Key::Down => {
                selected = (selected + 1) % items.len().max(1);
            }
            Key::Enter => return Ok(Some(selected)),
            Key::Back | Key::Quit => return Ok(None),
            Key::Refresh | Key::Other => {}
        }
    }
}

fn prompt_line(guard: &RawModeGuard, pal: &Palette, prompt: &str) -> io::Result<Option<String>> {
    guard.suspend_for_input(|| {
        println!();
        print!("  {} (blank to cancel): ", pal.title(prompt));
        io::stdout().flush()?;
        let mut line = String::new();
        io::stdin().read_line(&mut line)?;
        let trimmed = line.trim().to_string();
        if trimmed.is_empty() {
            Ok(None)
        } else {
            Ok(Some(trimmed))
        }
    })
}

fn show_message(guard: &RawModeGuard, pal: &Palette, title: &str, body: &str, is_err: bool) {
    clear_screen();
    let heading = if is_err {
        pal.err(title)
    } else {
        pal.title(title)
    };
    println!("{heading}");
    println!(
        "{}",
        pal.dim("────────────────────────────────────────────────────────────")
    );
    for line in body.lines() {
        println!("  {line}");
    }
    wait_any_key(guard, pal);
}

fn wait_any_key(_guard: &RawModeGuard, pal: &Palette) {
    println!("\n{}", pal.dim("  Press any key to continue..."));
    let _ = io::stdout().flush();
    let _ = read_key();
}

fn read_key() -> io::Result<Key> {
    let mut stdin = io::stdin();
    let mut buf = [0u8; 3];
    let n = stdin.read(&mut buf[..1])?;
    if n == 0 {
        return Ok(Key::Quit);
    }
    if buf[0] == 0x1b {
        // Attempt non-blocking or quick read for escape sequence tails; fallback to Esc.
        let mut next = [0u8; 2];
        if let Ok(m) = read_escape_tail(&mut stdin, &mut next)
            && m > 0
        {
            buf[1..1 + m].copy_from_slice(&next[..m]);
            return Ok(decode_key(&buf[..1 + m]));
        }
    }
    Ok(decode_key(&buf[..1]))
}

fn read_escape_tail(stdin: &mut io::Stdin, out: &mut [u8; 2]) -> io::Result<usize> {
    // Use `stty` min 0 time 1 briefly so bare Escape returns quickly without hanging.
    let _ = Command::new("stty")
        .args(["min", "0", "time", "1"])
        .stdin(std::process::Stdio::inherit())
        .status();
    let res = stdin.read(out);
    let _ = Command::new("stty")
        .args(["min", "1", "time", "0"])
        .stdin(std::process::Stdio::inherit())
        .status();
    res
}

fn clear_screen() {
    let mut out = io::stdout();
    let _ = write!(out, "\x1b[2J\x1b[H");
    let _ = out.flush();
}

fn gib(bytes: u64) -> f64 {
    bytes as f64 / (1024.0 * 1024.0 * 1024.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_navigation_keys() {
        assert_eq!(decode_key(b"\x1b[A"), Key::Up);
        assert_eq!(decode_key(b"\x1b[B"), Key::Down);
        assert_eq!(decode_key(b"\x1bOA"), Key::Up);
        assert_eq!(decode_key(b"j"), Key::Down);
        assert_eq!(decode_key(b"k"), Key::Up);
        assert_eq!(decode_key(b"\n"), Key::Enter);
        assert_eq!(decode_key(b"\x1b"), Key::Back);
        assert_eq!(decode_key(b"q"), Key::Quit);
    }

    #[test]
    fn expands_tilde_paths() {
        if let Some(home) = std::env::var_os("HOME") {
            assert_eq!(
                expand_tilde("~/Downloads/test.iso"),
                PathBuf::from(home).join("Downloads/test.iso")
            );
        }
        assert_eq!(
            expand_tilde("/tmp/test.iso"),
            PathBuf::from("/tmp/test.iso")
        );
    }
}
