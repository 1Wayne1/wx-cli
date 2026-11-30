use std::path::{Path, PathBuf};

use crate::PathsError;

pub(crate) struct PlatformBaseDirs {
    pub config_root: PathBuf,
    pub cache_root: PathBuf,
    pub state_root: PathBuf,
    pub logs_root: PathBuf,
}

impl PlatformBaseDirs {
    pub(crate) fn resolve(home: &Path) -> Result<Self, PathsError> {
        #[cfg(target_os = "macos")]
        {
            Ok(Self {
                config_root: home.join("Library/Application Support/wx-cli/config"),
                cache_root: home.join("Library/Caches/wx-cli"),
                state_root: home.join("Library/Application Support/wx-cli/state"),
                logs_root: home.join("Library/Logs/wx-cli"),
            })
        }

        #[cfg(target_os = "linux")]
        {
            let _ = home;
            let config_root = dirs::config_dir()
                .ok_or(PathsError::NoConfig)?
                .join("wx-cli");
            let cache_root = dirs::cache_dir().ok_or(PathsError::NoCache)?.join("wx-cli");
            let state_root = dirs::state_dir()
                .or_else(dirs::data_local_dir)
                .or_else(dirs::data_dir)
                .ok_or(PathsError::NoState)?
                .join("wx-cli");
            let logs_root = state_root.join("logs");
            Ok(Self {
                config_root,
                cache_root,
                state_root,
                logs_root,
            })
        }

        #[cfg(target_os = "windows")]
        {
            // When `home` was explicitly overridden (e.g. via `HOME` in tests or
            // portable setups), isolate all wx-cli directories under that custom home
            // instead of the OS Known Folders (`SHGetKnownFolderPath`).
            if dirs::home_dir().as_deref() != Some(home) {
                let roaming = home.join("AppData").join("Roaming").join("wx-cli");
                let local = home.join("AppData").join("Local").join("wx-cli");
                return Ok(Self {
                    config_root: roaming,
                    cache_root: local.join("cache"),
                    state_root: local.join("state"),
                    logs_root: local.join("logs"),
                });
            }

            let config_root = dirs::config_dir()
                .ok_or(PathsError::NoConfig)?
                .join("wx-cli");
            let cache_root = dirs::cache_dir().ok_or(PathsError::NoCache)?.join("wx-cli");
            let local_data = dirs::data_local_dir()
                .or_else(dirs::data_dir)
                .ok_or(PathsError::NoState)?
                .join("wx-cli");
            let state_root = local_data.join("state");
            let logs_root = local_data.join("logs");
            Ok(Self {
                config_root,
                cache_root,
                state_root,
                logs_root,
            })
        }

        #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
        {
            let _ = home;
            // Fallback: use XDG-like conventions
            let config_root = dirs::config_dir()
                .ok_or(PathsError::NoConfig)?
                .join("wx-cli");
            let cache_root = dirs::cache_dir().ok_or(PathsError::NoCache)?.join("wx-cli");
            let state_root = dirs::state_dir()
                .or_else(dirs::data_local_dir)
                .or_else(dirs::data_dir)
                .ok_or(PathsError::NoState)?
                .join("wx-cli");
            let logs_root = state_root.join("logs");
            Ok(Self {
                config_root,
                cache_root,
                state_root,
                logs_root,
            })
        }
    }
}
