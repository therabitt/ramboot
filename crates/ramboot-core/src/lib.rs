pub mod cleanup;
pub mod error;
pub mod guided;
pub mod host;
pub mod inspector;
pub mod ipxe;
pub mod kexec;
pub mod preflight;
pub mod sha256;
pub mod state;
pub mod strategy;

pub use cleanup::{
    CleanupDiscovery, DiscoveredManifest, OrphanEfiEntry, cleanup_manifest,
    cleanup_manifest_with_runner, delete_orphan_efi_entry, discover_cleanup,
    discover_cleanup_with_runner, discover_staged_manifests, parse_ramboot_efi_entries,
};
pub use error::{RambootError, Result};
pub use guided::{
    CommandOutput, CommandRunner, EfiBootNextStrategy, RAMBOOT_DIR_NAME, RESCUE_README_NAME,
    STAGING_MANIFEST_NAME, SystemRunner, build_efi_cmdline, efibootmgr_create_args,
    parse_boot_entries, parse_bootnext, parse_created_bootnum, slug_for_distro,
    validate_initrd_file, validate_kernel_header, validate_safe_relative_path,
};
pub use host::{
    BatteryInfo, FindmntRecord, FirmwareMode, HostAdapter, HostSnapshot, LinuxHost, LockdownMode,
    MemoryInfo, MountInfo, PartitionInfo, SecureBootState, StagingTarget, ToolAvailability,
    available_space_bytes, is_fat_filesystem, iso_fs_relative_path, parse_df_available_bytes,
    parse_findmnt_json, parse_findmnt_source_and_subvol, parse_partition_device, probe_iso_label,
    probe_kexec_loaded, resolve_staging_target,
};
pub use inspector::{
    DistroFamily, ImageDescriptor, ImageInspector, IsoEntry, IsoInspector, PayloadFile,
};
pub use ipxe::{
    IPXE_DEFAULT_LABEL, IPXE_SLUG, IpxeEspStrategy, NetworkSummary, probe_network_summary,
    validate_efi_binary,
};
pub use kexec::{
    DEFAULT_KEXEC_WORKDIR, KexecStrategy, build_kexec_cmdline, kexec_load_args,
};
pub use preflight::{
    CheckFinding, CheckSeverity, CompatibilityReport, DoctorReport, ModeReadiness,
    PreflightChecker,
};
pub use sha256::{Sha256, sha256_bytes, sha256_file};
pub use state::{AppliedState, DEFAULT_STATE_PATH, STATE_SCHEMA_VERSION, StagedFileRecord, StateStore};
pub use strategy::{
    BootMode, BootStrategy, CompatibilityStatus, ExecutionPlan, PlanRequest, PlanStep,
    PlannedFileCopy, ProgressSink, VerificationReport,
};
