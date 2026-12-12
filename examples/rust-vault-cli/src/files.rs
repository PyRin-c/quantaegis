//! File I/O assumes a trusted local directory with no hostile writers or cleaners.
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::Path;
use tempfile::{Builder, TempPath};
use zeroize::Zeroizing;

pub fn read(path: &Path, limit: usize) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(limit + 1));
    // Probe one extra byte on the actual stream, even if the file grew after open.
    File::open(path)?
        .take((limit + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "input too large",
        ));
    }
    Ok(bytes)
}

pub fn publish(destination: &Path, bytes: &[u8]) -> io::Result<()> {
    stage(destination, |file| file.write_all(bytes))
}

fn stage(destination: &Path, write: impl FnOnce(&mut File) -> io::Result<()>) -> io::Result<()> {
    let parent = destination.parent().ok_or(io::ErrorKind::InvalidInput)?;
    let mut options = OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // GENERIC_WRITE | WRITE_DAC | READ_CONTROL. Deny all sharing from creation.
        options
            .access_mode(0x4000_0000 | 0x0004_0000 | 0x0002_0000)
            .share_mode(0);
    }
    let (file, temp) = Builder::new()
        .prefix(".vault-")
        .rand_bytes(20)
        .make_in(parent, |path| options.open(path))?
        .into_parts();
    // Close the exclusive handle before TempPath cleanup, including on error.
    write_synced(file, write)?;
    commit(temp, destination)
}

fn write_synced(mut file: File, write: impl FnOnce(&mut File) -> io::Result<()>) -> io::Result<()> {
    #[cfg(windows)]
    restrict(&mut file)?;
    write(&mut file)?;
    file.sync_all()
}

#[cfg(windows)]
fn restrict(file: &mut File) -> io::Result<()> {
    use windows_permissions::{
        LocalBox, SecurityDescriptor,
        constants::{SeObjectType::SE_FILE_OBJECT, SecurityInformation as Info},
        utilities::current_process_sid,
        wrappers::{
            ConvertSecurityDescriptorToStringSecurityDescriptor as sddl, GetSecurityInfo,
            SetSecurityInfo,
        },
    };

    // Protect against inherited grants. Fail closed on filesystems without ACLs.
    let sid = current_process_sid()?;
    let private: LocalBox<SecurityDescriptor> = format!("D:P(A;;FA;;;{})", *sid).parse()?;
    let dacl = private.dacl().ok_or(io::ErrorKind::PermissionDenied)?;
    SetSecurityInfo(
        file,
        SE_FILE_OBJECT,
        Info::Dacl | Info::ProtectedDacl,
        None,
        None,
        Some(dacl),
        None,
    )?;
    let actual = GetSecurityInfo(file, SE_FILE_OBJECT, Info::Dacl)?;
    // Windows may retain the auto-inherited marker (AI) on a protected DACL.
    let actual = sddl(&actual, Info::Dacl)?
        .to_string_lossy()
        .replacen("D:PAI(", "D:P(", 1);
    if actual != sddl(&private, Info::Dacl)?.to_string_lossy() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

#[cfg(windows)]
fn commit(temp: TempPath, destination: &Path) -> io::Result<()> {
    // tempfile 3.27 uses MoveFileExW without MOVEFILE_REPLACE_EXISTING.
    temp.persist_noclobber(destination).map_err(|err| err.error)
}

#[cfg(unix)]
fn commit(temp: TempPath, destination: &Path) -> io::Result<()> {
    std::fs::hard_link(&temp, destination)?;
    temp.close()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn partial_write_and_late_collision_leave_no_temp() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let dest = dir.path().join("output");
        let partial = stage(&dest, |file| {
            file.write_all(b"partial")?;
            Err(io::Error::other("injected failure"))
        });
        assert!(partial.is_err());
        assert_eq!(dir.path().read_dir()?.count(), 0);
        let collision = stage(&dest, |file| {
            file.write_all(b"complete")?;
            std::fs::write(&dest, b"winner")
        });
        assert!(collision.is_err());
        assert_eq!(std::fs::read(&dest)?, b"winner");
        assert_eq!(dir.path().read_dir()?.count(), 1);
        Ok(())
    }

    #[test]
    fn restricted_before_first_write() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let dest = dir.path().join("output");
        stage(&dest, |file| {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                assert_eq!(file.metadata()?.permissions().mode() & 0o777, 0o600);
            }
            #[cfg(windows)]
            {
                let path = dir
                    .path()
                    .read_dir()?
                    .next()
                    .ok_or(io::ErrorKind::NotFound)??
                    .path();
                assert!(File::open(path).is_err());
            }
            file.write_all(b"test")
        })?;
        assert_eq!(std::fs::read(&dest)?, b"test");
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn published_file_has_protected_process_user_only_dacl() -> io::Result<()> {
        use windows_permissions::{
            constants::{
                AccessRights, AceType, SeObjectType::SE_FILE_OBJECT, SecurityInformation as Info,
            },
            utilities::current_process_sid,
            wrappers::{
                ConvertSecurityDescriptorToStringSecurityDescriptor as sddl, GetSecurityInfo,
            },
        };

        let dir = tempfile::tempdir()?;
        let dest = dir.path().join("output");
        publish(&dest, b"test")?;
        let file = File::open(dest)?;
        let sd = GetSecurityInfo(&file, SE_FILE_OBJECT, Info::Dacl)?;
        // P means protected. Windows may also retain the AI marker.
        assert!(sddl(&sd, Info::Dacl)?.to_string_lossy().starts_with("D:P"));
        let dacl = sd.dacl().expect("missing DACL");
        assert_eq!(dacl.len(), 1);
        let ace = dacl.get_ace(0).expect("missing process user ACE");
        assert_eq!(ace.ace_type(), AceType::ACCESS_ALLOWED_ACE_TYPE);
        assert!(ace.flags().is_empty());
        // The file owner can be the Administrators group on elevated runners.
        assert_eq!(ace.sid(), Some(&*current_process_sid()?));
        assert_eq!(ace.mask(), AccessRights::FileAllAccess);
        Ok(())
    }
}
