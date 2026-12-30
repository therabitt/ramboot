use serde::{Deserialize, Serialize};
use std::path::PathBuf;

use crate::error::Result;
use crate::host::HostSnapshot;
use crate::inspector::ImageDescriptor;
use crate::state::AppliedState;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BootMode {
    Guided,
    Kexec,
}

impl BootMode {
    pub fn label(self) -> &'static str {
        match self {
            BootMode::Guided => "Guided (UEFI BootNext + RAM copy)",
            BootMode::Kexec => "Minimal Disk Touch (kexec)",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompatibilityStatus {
    Supported,
    Warning,
    Blocked,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanStep {
    pub description: String,
    pub target: Option<String>,
    pub destructive: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionPlan {
    pub mode: BootMode,
    pub image_path: String,
    pub cmdline: String,
    pub dry_run: bool,
    pub keep_rescue: bool,
    pub steps: Vec<PlanStep>,
}

#[derive(Debug, Clone)]
pub struct PlanRequest {
    pub image: ImageDescriptor,
    pub staging_target: Option<PathBuf>,
    pub keep_rescue: bool,
    pub dry_run: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationReport {
    pub ok: bool,
    pub details: Vec<String>,
}

pub trait ProgressSink {
    fn on_step(&mut self, index: usize, total: usize, message: &str);
}

/// Strategy contract implemented by M2 (`EfiBootNextStrategy`), M3 (`KexecStrategy`),
/// and future backends (`IpxeEsp`, `WinBcdRamdisk`, `MicroRamTrampoline`).
pub trait BootStrategy {
    fn mode(&self) -> BootMode;
    fn check(&self, host: &HostSnapshot, image: &ImageDescriptor) -> CompatibilityStatus;
    fn plan(&self, host: &HostSnapshot, request: &PlanRequest) -> Result<ExecutionPlan>;
    fn apply(
        &self,
        plan: &ExecutionPlan,
        progress: &mut dyn ProgressSink,
    ) -> Result<AppliedState>;
    fn verify(&self, state: &AppliedState) -> Result<VerificationReport>;
    fn undo(&self, state: &AppliedState) -> Result<()>;
}
