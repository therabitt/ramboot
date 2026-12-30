use std::path::PathBuf;
use std::process::ExitCode;

use ramboot_core::{
    CheckFinding, CheckSeverity, HostAdapter, ImageInspector, IsoInspector, LinuxHost,
    ModeReadiness, PreflightChecker,
};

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
    if args.is_empty() || matches!(args[0].as_str(), "help" | "-h" | "--help") {
        print_help();
        return Ok(());
    }

    if matches!(args[0].as_str(), "-V" | "--version" | "version") {
        println!("ramboot {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }

    let json = args.iter().any(|a| a == "--json");
    let command = args[0].as_str();

    match command {
        "doctor" => cmd_doctor(json),
        "inspect" => {
            let path = args
                .iter()
                .skip(1)
                .find(|a| !a.starts_with('-'))
                .ok_or("missing path argument: usage `ramboot inspect <iso-or-dir> [--json]`")?;
            cmd_inspect(PathBuf::from(path), json)
        }
        other => Err(format!("unknown command `{other}` (run `ramboot help` for usage)").into()),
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
    println!("Security: Secure Boot {:?}, Lockdown {:?}", host.secure_boot, host.lockdown);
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
            println!(
                "  {:<16} {:>7.1} GiB  {:<8} {}",
                p.path,
                gib(p.size_bytes),
                p.fstype.as_deref().unwrap_or("-"),
                p.mount_point.as_deref().unwrap_or("")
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

fn cmd_inspect(path: PathBuf, json: bool) -> Result<(), Box<dyn std::error::Error>> {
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
    println!("Image size:     {:.2} GiB ({} entries)", gib(img.image_size_bytes), img.entry_count);
    println!("Kernel:         {}", img.kernel_path);
    println!("Initrd:         {}", img.initrd_path);
    println!("Rootfs:         {} ({:.2} GiB)", img.rootfs_path, gib(img.rootfs_size_bytes));
    println!("RAM boot flag:  {}", img.ram_boot_param);
    println!("Cmdline hint:   {}", img.recommended_cmdline);
    println!(
        "RAM budget:     {:.2} GiB min / {:.2} GiB recommended",
        gib(img.min_ram_bytes),
        gib(img.recommended_ram_bytes)
    );
    if img.exceeds_fat32_limit {
        println!("FAT32 warning:  exceeds 4 GiB single-file limit");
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

fn gib(bytes: u64) -> f64 {
    bytes as f64 / (1024.0 * 1024.0 * 1024.0)
}

fn print_help() {
    println!(
        "ramboot {} — USB-less OS installer toolkit (M1 read-only)\n\
         \n\
         USAGE:\n\
           ramboot doctor [--json]\n\
           ramboot inspect <iso-or-dir> [--json]\n\
           ramboot help\n\
           ramboot --version\n\
         \n\
         NOTES:\n\
           M1 commands are strictly read-only. Guided (BootNext), kexec, and\n\
           the interactive TUI wizard follow in M2–M4.",
        env!("CARGO_PKG_VERSION")
    );
}
