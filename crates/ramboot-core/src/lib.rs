pub mod error;
pub mod host;
pub mod inspector;
pub mod preflight;
pub mod state;
pub mod strategy;

pub use error::{RambootError, Result};
pub use host::{
    BatteryInfo, FirmwareMode, HostAdapter, HostSnapshot, LinuxHost, LockdownMode, MemoryInfo,
    MountInfo, PartitionInfo, SecureBootState, ToolAvailability,
};
pub use inspector::{
    DistroFamily, ImageDescriptor, ImageInspector, IsoEntry, IsoInspector,
};
pub use preflight::{
    CheckFinding, CheckSeverity, CompatibilityReport, DoctorReport, ModeReadiness,
    PreflightChecker,
};
pub use state::AppliedState;
pub use strategy::{
    BootMode, BootStrategy, CompatibilityStatus, ExecutionPlan, PlanRequest, PlanStep,
    ProgressSink, VerificationReport,
};
