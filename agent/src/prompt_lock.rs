//! Coordinates history unlock with processes outside the running agent.
use std::{
    fs::{File, OpenOptions},
    io,
    os::unix::fs::{MetadataExt as _, OpenOptionsExt as _},
    path::Path,
    time::Duration,
};

use nix::{
    errno::Errno,
    fcntl::{Flock, FlockArg, OFlag},
    unistd::geteuid,
};

pub fn try_lock(identity_path: &Path) -> io::Result<Option<Flock<File>>> {
    let path = identity_path.with_file_name("prompt.lock");
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags((OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK).bits())
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != geteuid().as_raw()
        || metadata.mode() & 0o777 != 0o600
        || metadata.nlink() != 1
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "invalid prompt lock",
        ));
    }
    match Flock::lock(file, FlockArg::LockExclusiveNonblock) {
        Ok(lock) => Ok(Some(lock)),
        Err((_, Errno::EWOULDBLOCK)) => Ok(None),
        Err((_, error)) => Err(error.into()),
    }
}

pub async fn wait(
    identity_path: &Path,
    deadline: tokio::time::Instant,
) -> anyhow::Result<Flock<File>> {
    let path = identity_path.to_owned();
    tokio::time::timeout_at(deadline, async move {
        loop {
            let path = path.clone();
            if let Some(guard) = tokio::task::spawn_blocking(move || try_lock(&path)).await?? {
                return Ok(guard);
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await?
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn unlock_and_external_signers_share_one_private_advisory_lock() {
        let dir = std::env::temp_dir().join(format!("oshioki-prompt-lock-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let identity = dir.join("agent.json");
        let lock = try_lock(&identity).unwrap().unwrap();
        assert!(try_lock(&identity).unwrap().is_none());
        drop(lock);
        assert!(try_lock(&identity).unwrap().is_some());
        std::fs::remove_file(dir.join("prompt.lock")).unwrap();
        symlink("/dev/null", dir.join("prompt.lock")).unwrap();
        assert!(try_lock(&identity).is_err());
        std::fs::remove_file(dir.join("prompt.lock")).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }
}
