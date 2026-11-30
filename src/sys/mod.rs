//! System inspection abstraction enabling deterministic offline testing via `--root`.

pub mod rootfs;

use crate::error::SystemError;

pub use rootfs::RootFsSystemView;

/// File metadata exposed by [`SystemView`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileMeta {
    /// Full Unix mode bits (file type + special bits + rwx permissions, e.g. `0o104755` or `0o4755`).
    pub mode: u32,
    /// Owner numeric UID.
    pub uid: u32,
    /// Owner numeric GID.
    pub gid: u32,
    pub is_file: bool,
    pub is_dir: bool,
    pub is_symlink: bool,
}

impl FileMeta {
    /// Returns the lower 12 permission + special mode bits (`0o7777`).
    pub const fn perm_bits(&self) -> u32 {
        self.mode & 0o7777
    }

    /// Returns `true` when the SUID bit (`0o4000`) is set.
    pub const fn is_suid(&self) -> bool {
        (self.mode & 0o4000) != 0
    }

    /// Returns `true` when the SGID bit (`0o2000`) is set.
    pub const fn is_sgid(&self) -> bool {
        (self.mode & 0o2000) != 0
    }

    /// Returns `true` when the world-writable bit (`0o0002`) is set.
    pub const fn is_world_writable(&self) -> bool {
        (self.mode & 0o0002) != 0
    }

    /// Returns `true` when the sticky bit (`0o1000`) is set.
    pub const fn has_sticky_bit(&self) -> bool {
        (self.mode & 0o1000) != 0
    }
}

/// Deterministic directory entry returned by [`SystemView::read_dir`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirEntryInfo {
    /// Entry file name (basename only).
    pub name: String,
    /// Normalized virtual absolute path (e.g. `/etc/sudoers.d/local`).
    pub path: String,
    pub is_file: bool,
    pub is_dir: bool,
    pub is_symlink: bool,
}

/// A single regular file discovered during [`SystemView::walk_files`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalkedFile {
    /// Normalized virtual absolute path (e.g. `/usr/bin/passwd`).
    pub path: String,
    pub meta: FileMeta,
}

/// Result of a deterministic recursive file walk.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WalkReport {
    /// Discovered regular files, sorted lexicographically by virtual path.
    pub files: Vec<WalkedFile>,
    /// Discovered directories (excluding root `/`), sorted lexicographically by virtual path.
    pub dirs: Vec<WalkedFile>,
    /// Virtual paths that could not be inspected due to permissions or I/O errors.
    pub unreadable_paths: Vec<String>,
}

/// Filtered security summary of a recursive filesystem walk (SUID/SGID and world-writable
/// entries only), avoiding retaining every regular file path in memory.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SecurityWalkReport {
    /// Regular files with the SUID or SGID bit set, sorted by virtual path.
    pub suid_sgid_files: Vec<WalkedFile>,
    /// Regular files with the world-writable bit (`o+w`) set, sorted by virtual path.
    pub world_writable_files: Vec<WalkedFile>,
    /// World-writable directories lacking the sticky bit (`+t`), sorted by virtual path.
    pub world_writable_dirs_no_sticky: Vec<WalkedFile>,
    /// Virtual paths that could not be inspected due to permissions or I/O errors.
    pub unreadable_paths: Vec<String>,
    /// Total regular files inspected during the walk.
    pub files_scanned: usize,
    /// Total directories inspected during the walk.
    pub dirs_scanned: usize,
}

/// Read-only abstraction over a Linux host filesystem or `--root` fixture tree.
///
/// In `--root` mode every path is resolved inside the root directory, including the symlinks met
/// along the way: no operation may ever reach a file of the host.
pub trait SystemView {
    /// Human-readable display root (`/` for live host, or the `--root` path).
    fn display_root(&self) -> &str;

    /// Reads a UTF-8 text file at the virtual path (e.g. `/proc/mounts`).
    fn read_to_string(&self, path: &str) -> Result<String, SystemError>;

    /// Reads raw bytes from a file at the virtual path (e.g. `/proc/config.gz`).
    fn read_bytes(&self, path: &str) -> Result<Vec<u8>, SystemError>;

    /// Returns `true` if a file or directory exists at the virtual path.
    fn exists(&self, path: &str) -> bool;

    /// Reads file metadata (mode, uid, gid, file type) without following a final symlink.
    fn metadata(&self, path: &str) -> Result<FileMeta, SystemError>;

    /// Reads the target of a symbolic link at the virtual path (e.g. `/dev/null` for a masked unit).
    ///
    /// The target is returned verbatim, never resolved.
    fn read_link(&self, path: &str) -> Result<String, SystemError>;

    /// Lists entries in a directory sorted lexicographically by name.
    fn read_dir(&self, path: &str) -> Result<Vec<DirEntryInfo>, SystemError>;

    /// Recursively walks regular files under `roots`, skipping any virtual directory in `skip_dirs`.
    ///
    /// Symlinks are never followed. Unreadable files or directories are recorded in
    /// [`WalkReport::unreadable_paths`] rather than silently discarded.
    fn walk_files(&self, roots: &[&str], skip_dirs: &[&str]) -> Result<WalkReport, SystemError>;

    /// Walks `roots` (skipping `skip_dirs`) and returns only SUID/SGID and world-writable findings
    /// plus entry counts. Implementations may cache this summary across checks within an audit.
    fn walk_security_entries(
        &self,
        roots: &[&str],
        skip_dirs: &[&str],
    ) -> Result<SecurityWalkReport, SystemError> {
        let walk = self.walk_files(roots, skip_dirs)?;
        let mut summary = SecurityWalkReport {
            unreadable_paths: walk.unreadable_paths,
            files_scanned: walk.files.len(),
            dirs_scanned: walk.dirs.len(),
            ..SecurityWalkReport::default()
        };
        for file in walk.files {
            if file.meta.is_suid() || file.meta.is_sgid() {
                summary.suid_sgid_files.push(file.clone());
            }
            if file.meta.is_world_writable() {
                summary.world_writable_files.push(file);
            }
        }
        for dir in walk.dirs {
            if dir.meta.is_world_writable() && !dir.meta.has_sticky_bit() {
                summary.world_writable_dirs_no_sticky.push(dir);
            }
        }
        Ok(summary)
    }

    /// Returns the target kernel release string (e.g. `6.8.0-45-generic`).
    fn kernel_release(&self) -> Result<String, SystemError>;
}
