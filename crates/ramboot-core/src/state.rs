use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::error::{RambootError, Result};
use crate::strategy::BootMode;

pub const DEFAULT_STATE_PATH: &str = "/var/lib/ramboot/state.json";
pub const STATE_SCHEMA_VERSION: u32 = 2;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StagedFileRecord {
    pub relative_path: String,
    pub absolute_path: String,
    pub size_bytes: u64,
    pub sha256: String,
}

/// Persisted JSON manifest created by M2+ strategies so `status` and `undo`
/// can safely revert every staged file and boot variable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppliedState {
    pub schema_version: u32,
    pub mode: BootMode,
    pub source_image: String,
    #[serde(default)]
    pub staging_root: Option<String>,
    #[serde(default)]
    pub staging_dir: Option<String>,
    pub staged_files: Vec<String>,
    #[serde(default)]
    pub file_records: Vec<StagedFileRecord>,
    pub efi_boot_num: Option<String>,
    #[serde(default)]
    pub efi_label: Option<String>,
    #[serde(default)]
    pub boot_next_armed: bool,
    pub keep_rescue: bool,
    pub created_at_unix: u64,
}

impl AppliedState {
    pub fn now_unix() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }
}

#[derive(Debug, Clone)]
pub struct StateStore {
    path: PathBuf,
}

impl Default for StateStore {
    fn default() -> Self {
        Self::new(DEFAULT_STATE_PATH)
    }
}

impl StateStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn load(&self) -> Result<Option<AppliedState>> {
        if !self.path.exists() {
            return Ok(None);
        }
        let text = fs::read_to_string(&self.path)?;
        let state: AppliedState = serde_json::from_str(&text).map_err(|e| {
            RambootError::ParseError(format!(
                "corrupt state manifest `{}`: {e}",
                self.path.display()
            ))
        })?;
        Ok(Some(state))
    }

    /// Atomically writes the state manifest (temp file + fsync + rename).
    pub fn save(&self, state: &AppliedState) -> Result<()> {
        let parent = self.path.parent().ok_or_else(|| {
            RambootError::InvalidState(format!(
                "state path `{}` has no parent directory",
                self.path.display()
            ))
        })?;
        fs::create_dir_all(parent)?;

        let json = serde_json::to_vec_pretty(state)
            .map_err(|e| RambootError::ParseError(format!("failed to serialize state: {e}")))?;

        let tmp_name = format!(
            ".{}.tmp.{}",
            self.path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("state.json"),
            std::process::id()
        );
        let tmp_path = parent.join(tmp_name);

        let write_result = (|| -> std::io::Result<()> {
            let mut file = File::create(&tmp_path)?;
            file.write_all(&json)?;
            file.write_all(b"\n")?;
            file.sync_all()?;
            drop(file);
            fs::rename(&tmp_path, &self.path)?;
            Ok(())
        })();

        if let Err(err) = write_result {
            let _ = fs::remove_file(&tmp_path);
            return Err(err.into());
        }
        Ok(())
    }

    pub fn remove(&self) -> Result<()> {
        if self.path.exists() {
            fs::remove_file(&self.path)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_state_path(name: &str) -> PathBuf {
        let base = std::env::temp_dir().join(format!(
            "ramboot_state_test_{name}_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        base.join("state.json")
    }

    #[test]
    fn state_store_roundtrips_and_removes() {
        let path = temp_state_path("roundtrip");
        let store = StateStore::new(&path);
        assert!(store.load().unwrap().is_none());

        let state = AppliedState {
            schema_version: STATE_SCHEMA_VERSION,
            mode: BootMode::Guided,
            source_image: "/tmp/arch.iso".into(),
            staging_root: Some("/boot".into()),
            staging_dir: Some("/boot/ramboot/arch-live".into()),
            staged_files: vec!["/boot/ramboot/arch-live/arch/boot/x86_64/vmlinuz-linux".into()],
            file_records: vec![StagedFileRecord {
                relative_path: "arch/boot/x86_64/vmlinuz-linux".into(),
                absolute_path: "/boot/ramboot/arch-live/arch/boot/x86_64/vmlinuz-linux".into(),
                size_bytes: 1234,
                sha256: "abcd".into(),
            }],
            efi_boot_num: Some("0005".into()),
            efi_label: Some("ramboot (Arch Linux)".into()),
            boot_next_armed: true,
            keep_rescue: false,
            created_at_unix: 1_700_000_000,
        };

        store.save(&state).unwrap();
        let loaded = store.load().unwrap().unwrap();
        assert_eq!(loaded, state);

        store.remove().unwrap();
        assert!(store.load().unwrap().is_none());
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }
}
