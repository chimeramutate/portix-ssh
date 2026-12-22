//! SFTP over its own SSH connection (the `sftp` subsystem), independent of
//! terminal sessions: a file browser never shares a channel with a shell.

use std::collections::HashMap;
use std::io::SeekFrom;
use std::path::{Path, PathBuf};

use russh::Disconnect;
use russh::client;
use russh_sftp::client::SftpSession;
use russh_sftp::protocol::{FileAttributes, OpenFlags};
use tokio::sync::OnceCell;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncSeekExt, AsyncWrite, AsyncWriteExt};

use crate::domain::errors::{PortixError, Result};
use crate::domain::profile::SshProfile;
use crate::domain::sftp::{RemoteFileEntry, TransferProgress};
use crate::infrastructure::ssh_client::{Client, connect_and_authenticate_profile};

/// Suffix of a file that is still being transferred. Its presence means an
/// interrupted transfer, which the next attempt resumes.
pub const PART_SUFFIX: &str = ".portix-part";

const TRANSFER_BUFFER: usize = 256 * 1024;

fn sftp_error(error: russh_sftp::client::error::Error) -> PortixError {
    PortixError::Sftp(error.to_string())
}

/// SFTP resolves relative paths against the login directory, so `~` maps
/// to `.` and `~/x` to `x`.
pub fn remote_path(path: &str) -> String {
    let path = path.trim();
    match path {
        "" | "~" => ".".to_owned(),
        _ => path.strip_prefix("~/").unwrap_or(path).to_owned(),
    }
}

/// Whether `name`, as sent by the server, is one path component. Callers
/// build local paths from it, so a hostile server must not be able to step
/// out of the download folder with `../../.zshrc`. `windows` adds the
/// separators only that platform reads, which are ordinary name characters
/// on a POSIX server.
fn is_safe_entry_name(name: &str, windows: bool) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.contains(['/', '\0'])
        && !(windows && name.contains(['\\', ':']))
}

fn join(dir: &str, name: &str) -> String {
    if dir.ends_with('/') {
        format!("{dir}{name}")
    } else {
        format!("{dir}/{name}")
    }
}

/// uid to user name, from `/etc/passwd` lines (`name:x:uid:...`).
fn parse_passwd(text: &str) -> HashMap<u32, String> {
    text.lines()
        .filter(|l| !l.starts_with('#'))
        .filter_map(|l| {
            let mut f = l.split(':');
            let name = f.next()?.trim();
            let uid = f.nth(1)?.trim().parse().ok()?;
            (!name.is_empty()).then(|| (uid, name.to_owned()))
        })
        .collect()
}

/// The user named for `meta`'s uid, or the uid itself.
fn owner_name(users: &HashMap<u32, String>, meta: &FileAttributes) -> Option<String> {
    meta.uid.map(|uid| users.get(&uid).cloned().unwrap_or_else(|| uid.to_string()))
}

pub struct SftpConnection {
    ssh: client::Handle<Client>,
    sftp: SftpSession,
    /// The server's users by uid, read once on the first listing.
    users: OnceCell<HashMap<u32, String>>,
}

impl SftpConnection {
    pub async fn open(profile: &SshProfile) -> Result<Self> {
        Self::over(connect_and_authenticate_profile(profile).await?).await
    }

    pub(crate) async fn over(ssh: client::Handle<Client>) -> Result<Self> {
        let channel = ssh.channel_open_session().await?;
        channel.request_subsystem(true, "sftp").await?;
        let sftp = SftpSession::new(channel.into_stream())
            .await
            .map_err(sftp_error)?;
        sftp.set_timeout(crate::infrastructure::ssh_client::sftp_timeout());
        Ok(Self { ssh, sftp, users: OnceCell::new() })
    }

    pub fn is_closed(&self) -> bool {
        self.ssh.is_closed()
    }

    pub async fn close(&self) {
        let _ = self.sftp.close().await;
        let _ = self
            .ssh
            .disconnect(Disconnect::ByApplication, "", "en")
            .await;
    }

    /// Absolute form of [path] (`~` expanded by the server).
    pub async fn resolve(&self, path: &str) -> Result<String> {
        self.sftp
            .canonicalize(remote_path(path))
            .await
            .map_err(sftp_error)
    }

    /// Folders first, then by name. Symlinks report their target's type.
    pub async fn list(&self, path: &str) -> Result<Vec<RemoteFileEntry>> {
        let dir = self.resolve(path).await?;
        let users = self.users().await;
        let mut entries = Vec::new();
        for entry in self.sftp.read_dir(dir.clone()).await.map_err(sftp_error)? {
            let name = entry.file_name();
            if !is_safe_entry_name(&name, cfg!(windows)) {
                continue;
            }
            let path = join(&dir, &name);
            let mut meta = entry.metadata();
            // A link's own owner, as `ls -l` shows it.
            let owner = owner_name(users, &meta);
            if meta.file_type().is_symlink() {
                if let Ok(target) = self.sftp.metadata(path.clone()).await {
                    meta = target;
                }
            }
            entries.push(RemoteFileEntry {
                name,
                path,
                is_directory: meta.is_dir(),
                size_bytes: meta.size.unwrap_or(0),
                modified_unix_seconds: meta.mtime.map_or(0, i64::from),
                mode: meta.permissions.unwrap_or(0) & 0o7777,
                owner,
            });
        }
        entries.sort_by(|a, b| {
            b.is_directory
                .cmp(&a.is_directory)
                .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
        });
        Ok(entries)
    }

    pub async fn read(&self, path: &str) -> Result<Vec<u8>> {
        self.sftp.read(remote_path(path)).await.map_err(sftp_error)
    }

    /// Replaces the file whole: the data goes to a new file beside it, which
    /// takes the old one's permissions (and owner, where the server allows)
    /// and is then renamed over it. A connection lost halfway leaves the old
    /// file as it was, never a cut-off one. A link is followed, so the file it
    /// points at changes. Where the folder takes no new files, the file is
    /// overwritten in place as before.
    pub async fn write(&self, path: &str, data: &[u8]) -> Result<()> {
        let path = remote_path(path);
        // The file a link points at; a new file is written at its own path.
        let target = match self.sftp.canonicalize(path.clone()).await {
            Ok(real) => real,
            Err(_) => path,
        };
        let old = self.sftp.metadata(target.clone()).await.ok();
        let (dir, name) = match target.rsplit_once('/') {
            Some((d, n)) => (format!("{d}/"), n),
            None => (String::new(), target.as_str()),
        };
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let temp = format!("{dir}.{name}.portix-save-{stamp}");
        let flags = OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::EXCLUDE;
        let Ok(mut file) = self.sftp.open_with_flags(temp.clone(), flags).await else {
            return self.write_in_place(&target, data).await;
        };
        let written = async {
            file.write_all(data).await?;
            file.shutdown().await?;
            if let Some(old) = &old {
                self.keep_attributes(&temp, old).await;
            }
            self.replace(&temp, &target, old.is_some()).await
        }
        .await;
        // The temp file goes only while the file is back at its name: if the
        // swap failed halfway, it holds the only copy of the new version.
        if written.is_err() && self.sftp.try_exists(target.clone()).await.unwrap_or(false) {
            let _ = self.sftp.remove_file(temp).await;
        }
        written
    }

    async fn write_in_place(&self, path: &str, data: &[u8]) -> Result<()> {
        let flags = OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::TRUNCATE;
        let mut file = self
            .sftp
            .open_with_flags(path, flags)
            .await
            .map_err(sftp_error)?;
        file.write_all(data).await?;
        file.shutdown().await?;
        Ok(())
    }

    /// The old file's permissions, then its owner; a server that refuses
    /// the owner (not root) still gets the permissions.
    async fn keep_attributes(&self, path: &str, old: &FileAttributes) {
        let mode = FileAttributes {
            permissions: old.permissions.map(|p| p & 0o7777),
            ..FileAttributes::empty()
        };
        let _ = self.sftp.set_metadata(path, mode).await;
        if let (Some(uid), Some(gid)) = (old.uid, old.gid) {
            let owner = FileAttributes {
                uid: Some(uid),
                gid: Some(gid),
                ..FileAttributes::empty()
            };
            let _ = self.sftp.set_metadata(path, owner).await;
        }
    }

    /// Puts `temp` at `target`. SFTP's rename refuses an existing name, so
    /// the old file steps aside first and comes back if the swap fails.
    async fn replace(&self, temp: &str, target: &str, exists: bool) -> Result<()> {
        if !exists {
            return self.sftp.rename(temp, target).await.map_err(sftp_error);
        }
        let aside = format!("{temp}-old");
        self.sftp.rename(target, aside.as_str()).await.map_err(sftp_error)?;
        if let Err(e) = self.sftp.rename(temp, target).await {
            if self.sftp.rename(aside.as_str(), target).await.is_err() {
                return Err(PortixError::Sftp(format!(
                    "{e}; the new version is in {temp} and the old one in {aside}"
                )));
            }
            return Err(sftp_error(e));
        }
        let _ = self.sftp.remove_file(aside).await;
        Ok(())
    }

    /// The server's users by uid. Not every server has a readable
    /// /etc/passwd; then owners show as uids.
    async fn users(&self) -> &HashMap<u32, String> {
        self.users
            .get_or_init(|| async {
                let text = self.sftp.read("/etc/passwd").await.unwrap_or_default();
                parse_passwd(&String::from_utf8_lossy(&text))
            })
            .await
    }

    /// The file at `path` (a link's target), as a listing would show it.
    pub async fn stat(&self, path: &str) -> Result<RemoteFileEntry> {
        let path = self.resolve(path).await?;
        let meta = self.sftp.metadata(path.clone()).await.map_err(sftp_error)?;
        Ok(RemoteFileEntry {
            name: path.rsplit('/').next().unwrap_or(&path).to_owned(),
            path: path.clone(),
            is_directory: meta.is_dir(),
            size_bytes: meta.size.unwrap_or(0),
            modified_unix_seconds: meta.mtime.map_or(0, i64::from),
            mode: meta.permissions.unwrap_or(0) & 0o7777,
            owner: owner_name(self.users().await, &meta),
        })
    }

    pub async fn create_dir(&self, path: &str) -> Result<()> {
        self.sftp
            .create_dir(remote_path(path))
            .await
            .map_err(sftp_error)
    }

    /// Creates an empty file; fails if something already exists there.
    pub async fn create_file(&self, path: &str) -> Result<()> {
        let flags = OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::EXCLUDE;
        let mut file = self
            .sftp
            .open_with_flags(remote_path(path), flags)
            .await
            .map_err(sftp_error)?;
        file.shutdown().await?;
        Ok(())
    }

    pub async fn chmod(&self, path: &str, mode: u32) -> Result<()> {
        let attrs = FileAttributes {
            permissions: Some(mode & 0o7777),
            ..FileAttributes::empty()
        };
        self.sftp
            .set_metadata(remote_path(path), attrs)
            .await
            .map_err(sftp_error)
    }

    pub async fn rename(&self, from: &str, to: &str) -> Result<()> {
        self.sftp
            .rename(remote_path(from), remote_path(to))
            .await
            .map_err(sftp_error)
    }

    /// Deletes a file, or a folder with everything in it. Symlinks are
    /// removed themselves, never followed.
    pub async fn remove(&self, path: &str) -> Result<()> {
        let path = self.resolve(path).await?;
        if path == "/" {
            return Err(PortixError::InvalidRequest(
                "refusing to delete /".to_owned(),
            ));
        }
        self.remove_resolved(&path).await
    }

    async fn remove_resolved(&self, path: &str) -> Result<()> {
        let meta = self
            .sftp
            .symlink_metadata(path.to_owned())
            .await
            .map_err(sftp_error)?;
        if !meta.is_dir() {
            return self
                .sftp
                .remove_file(path.to_owned())
                .await
                .map_err(sftp_error);
        }
        for entry in self
            .sftp
            .read_dir(path.to_owned())
            .await
            .map_err(sftp_error)?
        {
            let name = entry.file_name();
            if name != "." && name != ".." {
                Box::pin(self.remove_resolved(&join(path, &name))).await?;
            }
        }
        self.sftp
            .remove_dir(path.to_owned())
            .await
            .map_err(sftp_error)
    }

    /// Copies a file or folder on the server. SFTP has no server-side copy,
    /// so the bytes make a round trip through this machine.
    pub async fn copy(&self, from: &str, to: &str) -> Result<()> {
        let (from, to) = (remote_path(from), remote_path(to));
        let meta = self.sftp.metadata(from.clone()).await.map_err(sftp_error)?;
        if meta.is_dir() {
            self.sftp.create_dir(to.clone()).await.map_err(sftp_error)?;
            for entry in self.sftp.read_dir(from.clone()).await.map_err(sftp_error)? {
                let name = entry.file_name();
                if name != "." && name != ".." {
                    Box::pin(self.copy(&join(&from, &name), &join(&to, &name))).await?;
                }
            }
            return self.keep_mode(&to, meta.permissions).await;
        }
        let mut src = self.sftp.open(from).await.map_err(sftp_error)?;
        let flags = OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::EXCLUDE;
        let mut dst = self
            .sftp
            .open_with_flags(to.clone(), flags)
            .await
            .map_err(sftp_error)?;
        tokio::io::copy(&mut src, &mut dst).await?;
        dst.shutdown().await?;
        self.keep_mode(&to, meta.permissions).await
    }

    async fn keep_mode(&self, path: &str, mode: Option<u32>) -> Result<()> {
        match mode {
            Some(mode) => self.chmod(path, mode).await,
            None => Ok(()),
        }
    }

    /// Downloads into `<local>.portix-part`, resuming from its size, then
    /// renames it to [local]. [progress] returning false cancels.
    pub async fn download(
        &self,
        remote: &str,
        local: &Path,
        mut progress: impl FnMut(TransferProgress) -> bool,
    ) -> Result<()> {
        let remote = remote_path(remote);
        let total = self
            .sftp
            .metadata(remote.clone())
            .await
            .map_err(sftp_error)?
            .size
            .unwrap_or(0);
        let part = part_path(local);
        let done = resume_offset(
            tokio::fs::metadata(&part).await.ok().map(|m| m.len()),
            total,
        );

        let mut src = self.sftp.open(remote).await.map_err(sftp_error)?;
        src.seek(SeekFrom::Start(done)).await?;
        let mut dst = tokio::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .append(done > 0)
            .truncate(done == 0)
            .open(&part)
            .await?;
        copy_with_progress(&mut src, &mut dst, done, total, &mut progress).await?;
        dst.flush().await?;
        drop(dst);
        tokio::fs::rename(&part, local).await?;
        Ok(())
    }

    /// Uploads into `<remote>.portix-part`, resuming from its size, then
    /// replaces [remote], keeping the replaced file's permissions.
    /// [progress] returning false cancels.
    pub async fn upload(
        &self,
        local: &Path,
        remote: &str,
        mut progress: impl FnMut(TransferProgress) -> bool,
    ) -> Result<()> {
        let remote = remote_path(remote);
        let total = tokio::fs::metadata(local).await?.len();
        let part = format!("{remote}{PART_SUFFIX}");
        let existing_part = self.sftp.metadata(part.clone()).await.ok();
        let done = resume_offset(existing_part.and_then(|m| m.size), total);

        let mut flags = OpenFlags::WRITE | OpenFlags::CREATE;
        if done == 0 {
            flags |= OpenFlags::TRUNCATE;
        }
        let mut dst = self
            .sftp
            .open_with_flags(part.clone(), flags)
            .await
            .map_err(sftp_error)?;
        dst.seek(SeekFrom::Start(done)).await?;
        let mut src = tokio::fs::File::open(local).await?;
        src.seek(SeekFrom::Start(done)).await?;
        copy_with_progress(&mut src, &mut dst, done, total, &mut progress).await?;
        dst.shutdown().await?;

        // SFTP v3 rename refuses to overwrite, so the old file goes first.
        if let Ok(old) = self.sftp.metadata(remote.clone()).await {
            self.keep_mode(&part, old.permissions).await?;
            self.sftp
                .remove_file(remote.clone())
                .await
                .map_err(sftp_error)?;
        }
        self.sftp.rename(part, remote).await.map_err(sftp_error)
    }
}

fn part_path(local: &Path) -> PathBuf {
    let mut name = local.as_os_str().to_owned();
    name.push(PART_SUFFIX);
    PathBuf::from(name)
}

/// Where a transfer restarts given an existing part file of [part_len]
/// bytes. A part larger than the source cannot belong to it, so start over.
///
/// ponytail: a part is trusted by size alone; if the source changed between
/// attempts the result is corrupt. Compare a checksum if that matters.
fn resume_offset(part_len: Option<u64>, total: u64) -> u64 {
    part_len.filter(|&len| len <= total).unwrap_or(0)
}

async fn copy_with_progress<R, W>(
    src: &mut R,
    dst: &mut W,
    mut done: u64,
    total: u64,
    progress: &mut impl FnMut(TransferProgress) -> bool,
) -> Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; TRANSFER_BUFFER];
    while progress(TransferProgress { done, total }) {
        let n = src.read(&mut buf).await?;
        if n == 0 {
            return Ok(());
        }
        dst.write_all(&buf[..n]).await?;
        done += n as u64;
    }
    // Land the buffered writes so the part file holds exactly what was
    // reported, ready to resume from.
    dst.flush().await?;
    Err(PortixError::TransferCancelled)
}

#[cfg(test)]
mod tests {
    #[test]
    fn entry_names_that_leave_the_folder_are_refused() {
        for name in [
            "",
            ".",
            "..",
            "../.zshrc",
            "../../x",
            "/etc/passwd",
            "a/b",
            "a\0b",
        ] {
            assert!(!is_safe_entry_name(name, false), "{name:?}");
            assert!(!is_safe_entry_name(name, true), "{name:?}");
        }
    }

    #[test]
    fn windows_also_refuses_its_own_separators() {
        for name in ["..\\..\\x", "C:\\x", "file.txt:stream"] {
            assert!(is_safe_entry_name(name, false), "{name:?}");
            assert!(!is_safe_entry_name(name, true), "{name:?}");
        }
    }

    #[test]
    fn ordinary_names_are_kept() {
        for name in ["report.pdf", ".bashrc", "..hidden", "a b (1).txt", "résumé"] {
            assert!(is_safe_entry_name(name, false), "{name:?}");
            assert!(is_safe_entry_name(name, true), "{name:?}");
        }
    }

    use super::*;

    #[test]
    fn passwd_names_uids() {
        let users = parse_passwd("# comment\nroot:x:0:0:root:/root:/bin/bash\nasep:x:1000:1000::/home/asep:/bin/zsh\nbroken\n:x:5:5::/:/bin/sh\nodd:x:nan:0::/:\n");
        assert_eq!(users.get(&0).map(String::as_str), Some("root"));
        assert_eq!(users.get(&1000).map(String::as_str), Some("asep"));
        assert_eq!(users.len(), 2);
    }

    #[test]
    fn home_relative_paths_map_to_sftp_relative_paths() {
        assert_eq!(remote_path("~"), ".");
        assert_eq!(remote_path(" "), ".");
        assert_eq!(remote_path("~/a/b"), "a/b");
        assert_eq!(remote_path("/etc"), "/etc");
        assert_eq!(remote_path("~user"), "~user");
    }

    #[test]
    fn resume_only_from_a_part_that_fits_the_source() {
        assert_eq!(resume_offset(None, 10), 0);
        assert_eq!(resume_offset(Some(4), 10), 4);
        assert_eq!(resume_offset(Some(10), 10), 10);
        assert_eq!(resume_offset(Some(11), 10), 0);
    }
}
