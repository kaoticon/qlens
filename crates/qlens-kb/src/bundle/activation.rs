// Breadcrumb: qlens-kb / bundle / Failure-atomic cache activation.
//! The caller holds the cache writer lock through publication and recovery.

use super::{archive_name, BundleError, Snapshot};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use tempfile::NamedTempFile;

struct Change {
    path: PathBuf,
    backup: Option<PathBuf>,
}

pub(super) fn create_cache(cache: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.recursive(true).create(cache)
}

// Preserve already valid entries exactly. A corrupt regular file can be
// repaired by a verified import, but must remain recoverable until commit.
fn matches_copy(path: &Path, copy: &Snapshot) -> Result<bool, BundleError> {
    let mut original = File::open(path)?;
    if original.metadata()?.len() != copy.file.as_file().metadata()?.len() {
        return Ok(false);
    }
    let mut digest = Sha256::new();
    io::copy(&mut original, &mut digest)?;
    let pin = format!("sha256:{}", super::hex_lower(&digest.finalize()));
    Ok(pin == copy.digest)
}

pub(super) fn publish(
    cache: &Path,
    copies: Vec<Snapshot>,
    pointer: NamedTempFile,
) -> Result<(), BundleError> {
    let backups = tempfile::tempdir_in(cache)?;
    let mut changes = Vec::with_capacity(copies.len());
    let result = (|| -> Result<(), BundleError> {
        for copy in copies {
            let path = cache.join(archive_name(&copy.digest)?);
            let backup = match path.symlink_metadata() {
                Ok(metadata) if metadata.is_file() => {
                    if matches_copy(&path, &copy)? {
                        continue;
                    }
                    // Keep the exact inode, including its permissions. A hard
                    // link does not interrupt readers of the existing path.
                    let saved = backups.path().join(changes.len().to_string());
                    fs::hard_link(&path, &saved)?;
                    copy.file.persist(&path).map_err(|e| e.error)?;
                    Some(saved)
                }
                Ok(_) => {
                    return Err(BundleError::InvalidArchive(format!(
                        "expected a regular cached archive at {}",
                        path.display()
                    )))
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    copy.file.persist_noclobber(&path).map_err(|e| e.error)?;
                    None
                }
                Err(error) => return Err(error.into()),
            };
            changes.push(Change { path, backup });
        }
        pointer
            .persist(cache.join("current.json"))
            .map_err(|e| e.error)?;
        Ok(())
    })();

    if let Err(cause) = result {
        let mut failures = Vec::new();
        for Change { path, backup } in changes.into_iter().rev() {
            let restored = match backup {
                Some(saved) => fs::rename(saved, &path),
                None => fs::remove_file(&path),
            };
            if let Err(error) = restored {
                failures.push(format!("{}: {error}", path.display()));
            }
        }
        if !failures.is_empty() {
            return Err(BundleError::Io(io::Error::other(format!(
                "{cause}. Cache recovery failed ({}). Preserved backups at {}",
                failures.join(", "),
                backups.keep().display()
            ))));
        }
        return Err(cause);
    }
    Ok(())
}
