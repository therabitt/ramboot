use serde::{Deserialize, Serialize};

use crate::strategy::BootMode;

/// Persisted JSON manifest created by M2+ strategies so `status` and `undo`
/// can safely revert every staged file and boot variable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppliedState {
    pub schema_version: u32,
    pub mode: BootMode,
    pub source_image: String,
    pub staged_files: Vec<String>,
    pub efi_boot_num: Option<String>,
    pub keep_rescue: bool,
    pub created_at_unix: u64,
}
