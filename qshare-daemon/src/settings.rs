//! Reading and writing user settings.
//!
//! The file is one `key=value` per line. That is enough for four scalars and
//! keeps a config-format dependency out of the tree; if the settings ever grow
//! nested structure, swap this for a real format.
//!
//! Unreadable or malformed entries fall back to the default rather than
//! failing — a daemon that will not start because of a stray line is worse
//! than one that ignores it.

use std::path::PathBuf;

use tracing::{debug, warn};

use qshare_proto::dbus_iface::{Settings, Visibility};

/// How long `temporary` visibility lasts when the user has not chosen.
const DEFAULT_TEMPORARY_SECONDS: u32 = 300;

/// Settings as they are before the user has touched anything.
pub fn defaults() -> Settings {
    Settings {
        device_name: default_device_name(),
        download_directory: default_download_dir().to_string_lossy().into_owned(),
        visibility: Visibility::Visible.to_string(),
        temporary_visibility_seconds: DEFAULT_TEMPORARY_SECONDS,
    }
}

/// The name this device advertises to peers.
pub fn default_device_name() -> String {
    std::fs::read_to_string("/etc/hostname")
        .map(|name| name.trim().to_owned())
        .ok()
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| "QShare Linux".to_owned())
}

/// Where received files go when nothing else is configured.
pub fn default_download_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("XDG_DOWNLOAD_DIR").filter(|dir| !dir.is_empty()) {
        return PathBuf::from(dir);
    }
    if let Some(dir) = download_dir_from_user_dirs() {
        return dir;
    }
    match std::env::var_os("HOME") {
        Some(home) => PathBuf::from(home).join("Downloads"),
        None => PathBuf::from("/tmp"),
    }
}

/// Read the download directory from `user-dirs.dirs`, which is where desktop
/// environments actually record it — the environment variable is usually unset.
fn download_dir_from_user_dirs() -> Option<PathBuf> {
    let home = std::env::var_os("HOME")?;
    let contents = std::fs::read_to_string(config_home()?.join("user-dirs.dirs")).ok()?;

    for line in contents.lines() {
        let Some(value) = line.trim().strip_prefix("XDG_DOWNLOAD_DIR=") else {
            continue;
        };
        let value = value.trim().trim_matches('"');
        return Some(match value.strip_prefix("$HOME/") {
            Some(relative) => PathBuf::from(&home).join(relative),
            None => PathBuf::from(value),
        });
    }

    None
}

fn config_home() -> Option<PathBuf> {
    if let Some(dir) = std::env::var_os("XDG_CONFIG_HOME").filter(|dir| !dir.is_empty()) {
        return Some(PathBuf::from(dir));
    }
    std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".config"))
}

fn settings_path() -> Option<PathBuf> {
    Some(config_home()?.join("qshare").join("settings.conf"))
}

/// Load settings, filling anything missing or unparseable from [`defaults`].
pub fn load() -> Settings {
    let mut settings = defaults();

    let Some(path) = settings_path() else {
        return settings;
    };
    let contents = match std::fs::read_to_string(&path) {
        Ok(contents) => contents,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            debug!(path = %path.display(), "no settings file yet, using defaults");
            return settings;
        }
        Err(e) => {
            warn!(path = %path.display(), "could not read settings, using defaults: {e}");
            return settings;
        }
    };

    for line in contents.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            warn!("ignoring settings line without a '=': {line}");
            continue;
        };
        let value = value.trim();

        match key.trim() {
            "device_name" if !value.is_empty() => settings.device_name = value.to_owned(),
            "download_directory" if !value.is_empty() => {
                settings.download_directory = value.to_owned()
            }
            "visibility" => match Visibility::parse(value) {
                Some(visibility) => settings.visibility = visibility.to_string(),
                None => warn!("ignoring unknown visibility '{value}'"),
            },
            "temporary_visibility_seconds" => match value.parse::<u32>() {
                Ok(seconds) => settings.temporary_visibility_seconds = seconds,
                Err(_) => warn!("ignoring non-numeric temporary_visibility_seconds '{value}'"),
            },
            other => warn!("ignoring unknown setting '{other}'"),
        }
    }

    settings
}

/// Write settings back to disk, creating the directory if needed.
pub fn save(settings: &Settings) -> anyhow::Result<()> {
    let path = settings_path()
        .ok_or_else(|| anyhow::anyhow!("cannot locate a config directory (is HOME set?)"))?;

    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }

    // Values are written raw, so a newline in one would corrupt the file.
    let contents = format!(
        "# QShare settings. Rewritten by the daemon whenever they change.\n\
         device_name={}\n\
         download_directory={}\n\
         visibility={}\n\
         temporary_visibility_seconds={}\n",
        single_line(&settings.device_name),
        single_line(&settings.download_directory),
        single_line(&settings.visibility),
        settings.temporary_visibility_seconds,
    );

    std::fs::write(&path, contents)?;
    debug!(path = %path.display(), "settings saved");
    Ok(())
}

/// Collapse anything that would break the one-pair-per-line format.
fn single_line(value: &str) -> String {
    value.replace(['\n', '\r'], " ")
}

/// Reject settings that would leave the daemon in a broken state.
pub fn validate(settings: &Settings) -> Result<(), String> {
    if settings.device_name.trim().is_empty() {
        return Err("device_name cannot be empty".to_owned());
    }
    // A single length byte carries the name in the advertisement.
    if settings.device_name.len() > 255 {
        return Err("device_name cannot exceed 255 bytes".to_owned());
    }
    if settings.download_directory.trim().is_empty() {
        return Err("download_directory cannot be empty".to_owned());
    }
    if !PathBuf::from(&settings.download_directory).is_absolute() {
        return Err("download_directory must be an absolute path".to_owned());
    }
    if Visibility::parse(&settings.visibility).is_none() {
        return Err(format!(
            "visibility must be 'visible', 'hidden', or 'temporary', not '{}'",
            settings.visibility
        ));
    }
    if settings.temporary_visibility_seconds == 0 {
        return Err("temporary_visibility_seconds must be greater than zero".to_owned());
    }
    Ok(())
}
