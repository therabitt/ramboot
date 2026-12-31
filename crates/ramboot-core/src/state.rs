use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::error::{RambootError, Result};
use crate::strategy::BootMode;

pub const DEFAULT_STATE_PATH: &str = "/var/lib/ramboot/state.json";
pub const STATE_SCHEMA_VERSION: u32 = 2;

static TEMP_FILE_SEQUENCE: AtomicU64 = AtomicU64::new(0);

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
        let text = match fs::read_to_string(&self.path) {
            Ok(text) => text,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(err.into()),
        };
        let state: AppliedState = serde_json::from_str(&text).map_err(|e| {
            RambootError::ParseError(format!(
                "corrupt state manifest `{}`: {e}",
                self.path.display()
            ))
        })?;
        if state.schema_version != STATE_SCHEMA_VERSION {
            return Err(RambootError::InvalidState(format!(
                "unsupported state schema version {}; this build supports version {}",
                state.schema_version, STATE_SCHEMA_VERSION
            )));
        }
        Ok(Some(state))
    }

    /// Atomically writes the state manifest using an exclusively-created,
    /// owner-only temporary file in the destination directory.
    pub fn save(&self, state: &AppliedState) -> Result<()> {
        if state.schema_version != STATE_SCHEMA_VERSION {
            return Err(RambootError::InvalidState(format!(
                "refusing to save state schema version {}; expected {}",
                state.schema_version, STATE_SCHEMA_VERSION
            )));
        }

        let parent = self.path.parent().ok_or_else(|| {
            RambootError::InvalidState(format!(
                "state path `{}` has no parent directory",
                self.path.display()
            ))
        })?;
        fs::create_dir_all(parent)?;

        let file_name = self
            .path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("state.json");
        let json = serde_json::to_vec_pretty(state)
            .map_err(|e| RambootError::ParseError(format!("failed to serialize state: {e}")))?;

        // create_new is an atomic O_EXCL-style operation: an existing regular
        // file or symlink at this name is never opened or truncated.
        let (tmp_path, mut file) = loop {
            let sequence = TEMP_FILE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
            let candidate = parent.join(format!(
                ".{file_name}.tmp.{}.{}",
                std::process::id(),
                sequence
            ));
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            match options.open(&candidate) {
                Ok(file) => break (candidate, file),
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(err.into()),
            }
        };

        let write_result = (|| -> std::io::Result<()> {
            file.write_all(&json)?;
            file.write_all(b"\\n")?;
            file.sync_all()?;
            drop(file);
            fs::rename(&tmp_path, &self.path)?;
            // Persist the directory entry update as well as the file contents.
            #[cfg(unix)]
            OpenOptions::new().read(true).open(parent)?.sync_all()?;
            Ok(())
        })();

        if let Err(err) = write_result {
            let _ = fs::remove_file(&tmp_path);
            return Err(err.into());
        }
        Ok(())
    }

    pub fn remove(&self) -> Result<()> {
        match fs::remove_file(&self.path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err.into()),
        }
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

    fn sample_state() -> AppliedState {
        AppliedState {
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
        }
    }

    #[test]
    fn state_store_roundtrips_and_removes() {
        let path = temp_state_path("roundtrip");
        let store = StateStore::new(&path);
        assert!(store.load().unwrap().is_none());

        let state = sample_state();
        store.save(&state).unwrap();
        assert_eq!(store.load().unwrap(), Some(state));

        store.remove().unwrap();
        assert!(store.load().unwrap().is_none());
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn rejects_unsupported_schema_versions_on_load_and_save() {
        let path = temp_state_path("schema");
        let store = StateStore::new(&path);
        let mut state = sample_state();
        state.schema_version = STATE_SCHEMA_VERSION + 1;
        assert!(store.save(&state).is_err());

        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, serde_json::to_vec(&state).unwrap()).unwrap();
        assert!(store.load().is_err());
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[cfg(unix)]
    #[test]
    fn save_does_not_follow_precreated_temp_symlink() {
        use std::os::unix::fs::symlink;

        let path = temp_state_path("symlink");
        let parent = path.parent().unwrap();
        fs::create_dir_all(parent).unwrap();
        let victim = parent.join("victim");
        fs::write(&victim, b"keep me").unwrap();

        // The first candidate sequence for this process may have been used by
        // earlier tests, so pre-create candidates until one matches a fresh
        // store attempt by observing that the victim remains untouched.
        let store = StateStore::new(&path);
        let sequence = TEMP_FILE_SEQUENCE.load(Ordering::Relaxed);
        let candidate = parent.join(format!(
            ".state.json.tmp.{}.{}",
            std::process::id(),
            sequence
        ));
        symlink(&victim, &candidate).unwrap();
        store.save(&sample_state()).unwrap();

        assert_eq!(fs::read(&victim).unwrap(), b"keep me");
        assert!(fs::symlink_metadata(&candidate).is_ok());
        let _ = fs::remove_dir_all(parent);
    }
}
