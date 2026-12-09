//! Whether only root (Administrators on Windows) can replace a binary. The
//! service runs `mwsqld` from where it was put, so whoever can replace that
//! file, or a folder above it, gets the database logins.
//!
//! On Linux an ACL that lets someone write shows up as the group's write bit. On
//! macOS it does not, so ACLs are read there.

use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};

/// Refuse characters that the unit, the plist, PowerShell or the printed shell
/// steps would interpret, and relative paths: the service has its own directory.
pub fn check_text(path: &Path) -> Result<()> {
    let text = path.to_str().context("the path is not valid Unicode")?;
    let extra = if cfg!(windows) {
        r"\:/._-+()~ "
    } else if cfg!(target_os = "macos") {
        "/._-+ "
    } else {
        "/._-+"
    };
    if let Some(c) = text
        .chars()
        .find(|&c| !c.is_alphanumeric() && !extra.contains(c))
    {
        bail!("{text}: {c:?} cannot be used in a service path; choose another folder");
    }
    if !path.is_absolute() || text.ends_with('\\') {
        bail!("{text}: give the full path, without a trailing backslash");
    }
    Ok(())
}

/// The real path of `path`, for the service to run. Refused if anyone but root
/// can replace it.
pub fn checked(path: &Path) -> Result<PathBuf> {
    let real = resolve(path)?;
    check_text(&real)?;
    let found = problems(&real)?;
    if !found.is_empty() {
        bail!("{}", refusal(&real, &found));
    }
    Ok(real)
}

/// Follow every symlink. Windows answers in the `\\?\C:\` form, which is not
/// what the service should be registered with.
pub fn resolve(path: &Path) -> Result<PathBuf> {
    let real = std::fs::canonicalize(path)
        .with_context(|| format!("{} (install the binaries first)", path.display()))?;
    if !real.is_file() {
        bail!("{} is not a file", real.display());
    }
    if cfg!(windows) {
        let text = real.to_string_lossy();
        match text.strip_prefix(r"\\?\") {
            Some(local) if !local.starts_with("UNC") => return Ok(local.into()),
            _ => bail!("{text} is on a network share; copy it to a local folder"),
        }
    }
    Ok(real)
}

/// Who else can replace what `path` leads to: one line per file or folder.
/// Empty if only root can. A symlink on the way counts as well, with everything
/// its target leads through.
pub fn problems(path: &Path) -> Result<Vec<String>> {
    let mut found = Vec::new();
    let mut todo = vec![path.to_path_buf()];
    let mut links = 0;
    while let Some(path) = todo.pop() {
        // Without this, `link/` and `link/.` are seen as what they lead to.
        let path: PathBuf = path.components().collect();
        for (depth, p) in path.ancestors().enumerate() {
            let check = || format!("check {}", p.display());
            if p.symlink_metadata().with_context(check)?.is_symlink() {
                links += 1;
                if cfg!(windows) || links > 40 {
                    bail!("{} is a link; use the real path", p.display());
                }
                let target = std::fs::read_link(p).with_context(check)?;
                todo.push(p.parent().unwrap_or(p).join(target));
            }
            let why = who_else(p, depth).with_context(check)?;
            found.extend(why.map(|w| format!("{}: {w}", p.display())));
        }
    }
    found.sort();
    found.dedup();
    Ok(found)
}

fn refusal(real: &Path, found: &[String]) -> String {
    let dir = real.parent().unwrap_or(real).display();
    let fix = if cfg!(windows) {
        format!(
            "Put the binaries in a folder only administrators can write to, and use them from there\n\
             (PowerShell, as administrator):\n  \
             New-Item -ItemType Directory -Force \"$env:ProgramFiles\\middleWHERE\"\n  \
             Copy-Item \"{dir}\\mwsql*.exe\" \"$env:ProgramFiles\\middleWHERE\"\n\
             If they are there already, reset each path listed above:\n  \
             takeown.exe /A /F \"<path>\"; icacls.exe \"<path>\" /reset"
        )
    } else {
        // Homebrew owns /usr/local/bin on Intel Macs.
        let (to, acl) = if cfg!(target_os = "macos") {
            ("/opt/middlewhere", "; sudo chmod -N \"<path>\"")
        } else {
            ("/usr/local/bin", "")
        };
        format!(
            "Put the binaries in a folder only root can write to, and use them from there:\n  \
             sudo mkdir -p {to}\n  \
             sudo install -m 0755 \"{dir}\"/mwsql* {to}/\n\
             If they are there already, fix each path listed above:\n  \
             sudo chown 0:0 \"<path>\"; sudo chmod go-w \"<path>\"{acl}"
        )
    };
    format!(
        "{} cannot run as the service: whoever can replace it gets the database logins.\n  {}\n{fix}\n\
         If an AI agent has used an account that can write there, download the binaries again.",
        real.display(),
        found.join("\n  "),
    )
}

#[cfg(unix)]
fn who_else(p: &Path, _depth: usize) -> Result<Option<String>> {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::metadata(p)?;
    Ok(if m.uid() != 0 {
        Some(format!("owned by uid {}, not root", m.uid()))
    } else if m.mode() & 0o022 != 0 {
        let mode = m.mode() & 0o7777;
        Some(format!("writable by group or others (mode {mode:04o})"))
    } else if cfg!(target_os = "macos") {
        let out = std::process::Command::new("/bin/ls")
            .arg("-lde")
            .arg(p)
            .output()?;
        if !out.status.success() {
            bail!("/bin/ls -lde failed");
        }
        acl_grant(&String::from_utf8_lossy(&out.stdout))
            .map(|entry| format!("has an ACL that may let others change it ({entry})"))
    } else {
        None
    })
}

/// The first entry in the output of macOS `ls -lde` that allows more than
/// reading, whoever it is for: ` 0: user:bob allow write,append`.
#[cfg(unix)]
fn acl_grant(ls: &str) -> Option<&str> {
    const READS: [&str; 11] = [
        "read",
        "execute",
        "list",
        "search",
        "readattr",
        "readextattr",
        "readsecurity",
        "file_inherit",
        "directory_inherit",
        "limit_inherit",
        "only_inherit",
    ];
    ls.lines().skip(1).map(str::trim).find(|entry| {
        entry
            .rsplit_once(" allow ")
            .is_some_and(|(_, rights)| rights.split(',').any(|r| !READS.contains(&r.trim())))
    })
}

/// `depth` 0 is the file, 1 its folder, where a DLL could be planted too. In
/// the folders above only replacing a child matters.
#[cfg(windows)]
fn who_else(p: &Path, depth: usize) -> Result<Option<String>> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{LocalFree, GENERIC_ALL, GENERIC_WRITE, HLOCAL};
    use windows_sys::Win32::Security::Authorization::{GetNamedSecurityInfoW, SE_FILE_OBJECT};
    use windows_sys::Win32::Security::{
        GetAce, ACCESS_ALLOWED_ACE, ACL, DACL_SECURITY_INFORMATION, INHERIT_ONLY_ACE,
        OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        DELETE, FILE_APPEND_DATA, FILE_DELETE_CHILD, FILE_WRITE_DATA, WRITE_DAC, WRITE_OWNER,
    };

    let mut dangerous = GENERIC_ALL | GENERIC_WRITE | WRITE_DAC | WRITE_OWNER;
    // A drive root cannot be deleted or renamed, and often allows it.
    if p.parent().is_some() {
        dangerous |= DELETE;
    }
    if depth > 0 {
        dangerous |= FILE_DELETE_CHILD;
    }
    if depth < 2 {
        dangerous |= FILE_WRITE_DATA | FILE_APPEND_DATA;
    }

    let wide: Vec<u16> = p.as_os_str().encode_wide().chain([0]).collect();
    let mut owner: PSID = std::ptr::null_mut();
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: `wide` is NUL-terminated and the out pointers are valid.
    let rc = unsafe {
        GetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            std::ptr::null_mut(),
            &mut dacl,
            std::ptr::null_mut(),
            &mut sd,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::from_raw_os_error(rc as i32).into());
    }
    struct FreeSd(PSECURITY_DESCRIPTOR);
    impl Drop for FreeSd {
        fn drop(&mut self) {
            unsafe { LocalFree(self.0 as HLOCAL) };
        }
    }
    let _sd = FreeSd(sd);

    if owner.is_null() || dacl.is_null() {
        return Ok(Some("everyone has full access".into()));
    }
    // SAFETY: the owner, the ACL and its entries live in `sd`, freed on return.
    unsafe {
        if !trusted(owner) {
            return Ok(Some(format!("owned by {}", account(owner))));
        }
        for i in 0..(*dacl).AceCount as u32 {
            let mut ace = std::ptr::null_mut();
            if GetAce(dacl, i, &mut ace) == 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            let ace = ace as *mut ACCESS_ALLOWED_ACE;
            let header = (*ace).Header;
            if header.AceFlags as u32 & INHERIT_ONLY_ACE != 0 {
                continue;
            }
            match header.AceType {
                // ACCESS_ALLOWED, and its callback form with the same layout,
                // whose condition is taken as met.
                0 | 9 => {}
                // The deny types only take rights away.
                1 | 6 | 10 | 12 => continue,
                other => return Ok(Some(format!("has an unknown ACL entry (type {other})"))),
            }
            let sid = &raw mut (*ace).SidStart as PSID;
            if (*ace).Mask & dangerous != 0 && !trusted(sid) {
                return Ok(Some(format!("{} can change it", account(sid))));
            }
        }
    }
    Ok(None)
}

/// SYSTEM, Administrators, TrustedInstaller, and the two placeholders that
/// stand for the owner, who is checked on their own.
///
/// # Safety
/// `sid` must point to a valid SID.
#[cfg(windows)]
unsafe fn trusted(sid: windows_sys::Win32::Security::PSID) -> bool {
    const TRUSTED: [&str; 5] = [
        "S-1-5-18",
        "S-1-5-32-544",
        "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",
        "S-1-3-0",
        "S-1-3-4",
    ];
    unsafe { mw_core::winsid::sid_string(sid) }.is_some_and(|s| TRUSTED.contains(&s.as_str()))
}

/// `DOMAIN\name` of a SID, or the SID itself when it has no name.
///
/// # Safety
/// `sid` must point to a valid SID.
#[cfg(windows)]
pub(crate) unsafe fn account(sid: windows_sys::Win32::Security::PSID) -> String {
    use windows_sys::Win32::Security::LookupAccountSidW;
    let (mut name, mut domain) = ([0u16; 256], [0u16; 256]);
    let (mut n, mut d, mut kind) = (256, 256, 0);
    let ok = unsafe {
        LookupAccountSidW(
            std::ptr::null(),
            sid,
            name.as_mut_ptr(),
            &mut n,
            domain.as_mut_ptr(),
            &mut d,
            &mut kind,
        )
    };
    if ok == 0 {
        return unsafe { mw_core::winsid::sid_string(sid) }.unwrap_or_else(|| "someone".into());
    }
    let text = |b: &[u16], n: u32| String::from_utf16_lossy(&b[..n as usize]);
    match (text(&domain, d), text(&name, n)) {
        (d, n) if d.is_empty() => n,
        (d, n) => format!(r"{d}\{n}"),
    }
}

/// The file a registered Windows service runs. `None` if there is no such
/// service.
#[cfg(windows)]
pub fn registered(service_name: &str) -> Result<Option<PathBuf>> {
    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
    use windows_sys::Win32::System::Registry::{
        RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_EXPAND_SZ, RRF_RT_REG_SZ,
    };
    let wide = |s: &str| s.encode_utf16().chain([0]).collect::<Vec<u16>>();
    let key = wide(&format!(
        r"SYSTEM\CurrentControlSet\Services\{service_name}"
    ));
    let value = wide("ImagePath");
    let mut buf = vec![0u16; 32 * 1024];
    let mut bytes = (buf.len() * 2) as u32;
    // SAFETY: both names are NUL-terminated and `buf` holds `bytes` bytes.
    let rc = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            value.as_ptr(),
            RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ,
            std::ptr::null_mut(),
            buf.as_mut_ptr().cast(),
            &mut bytes,
        )
    };
    match rc {
        ERROR_SUCCESS => {
            let text = String::from_utf16_lossy(&buf[..bytes as usize / 2]);
            let command = text.trim_end_matches('\0');
            let exe = command_exe(command).with_context(|| {
                format!(
                    "the {service_name} service is registered as {command}: without quotes \
                     around the path, Windows may run another program. Remove it and run init \
                     again; the config is kept (PowerShell, as administrator):\n  \
                     Stop-Service {service_name}\n  sc.exe delete {service_name}"
                )
            })?;
            Ok(Some(exe.into()))
        }
        ERROR_FILE_NOT_FOUND => Ok(None),
        e => Err(std::io::Error::from_raw_os_error(e as i32))
            .with_context(|| format!("read the path of the {service_name} service")),
    }
}

/// The program in a service's command line. `None` if Windows has to guess it:
/// for `C:\My Tools\m.exe` it tries `C:\My.exe` first.
#[cfg(any(windows, test))]
fn command_exe(command: &str) -> Option<&str> {
    let c = command.trim();
    if let Some(quoted) = c.strip_prefix('"') {
        return quoted.split_once('"').map(|(exe, _)| exe);
    }
    let exe = c.split_whitespace().next()?;
    exe.to_ascii_lowercase().ends_with(".exe").then_some(exe)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_that_a_template_would_interpret_are_refused() {
        let root = if cfg!(windows) { r"C:\" } else { "/" };
        let ok = |s: &str| check_text(Path::new(&format!("{root}{s}"))).is_ok();
        assert!(ok("opt/middle-where_1.2+x/mwsqld"));
        assert_eq!(ok("Program Files/x"), !cfg!(target_os = "linux"));
        for c in "'\"`$%;&|<>*?{}[]\n\t!#^=,\u{2019}".chars() {
            assert!(!ok(&format!("a{c}b")), "{c:?}");
        }
        assert!(check_text(Path::new("bin/mwsqld")).is_err());
        #[cfg(windows)]
        assert!(check_text(Path::new("C:\\state\\")).is_err());
    }

    #[test]
    fn service_command_lines_give_the_program() {
        for (line, exe) in [
            (
                r#""C:\Program Files\m\mwsqld.exe" service --state-dir "C:\x""#,
                Some(r"C:\Program Files\m\mwsqld.exe"),
            ),
            (r"C:\m\mwsqld.EXE service", Some(r"C:\m\mwsqld.EXE")),
            (r"C:\My Tools\mwsqld.exe service", None),
            (r"C:\m\mwsqld service", None),
            ("", None),
        ] {
            assert_eq!(command_exe(line), exe, "{line}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn acl_entries_that_allow_changes_are_found() {
        let ls = |entries: &str| format!("-rwxr-xr-x+ 1 root  wheel  5 Dec  8 10:00 /x\n{entries}");
        for fine in [
            "",
            " 0: group:everyone deny delete\n",
            " 0: user:bob allow read,execute,readattr\n 1: user:bob inherited allow list,search,file_inherit\n",
        ] {
            assert_eq!(acl_grant(&ls(fine)), None, "{fine}");
        }
        for bad in [
            " 0: group:everyone deny delete\n 1: user:bob allow read,write\n",
            " 0: user:bob inherited allow delete_child\n",
            " 0: user:bob allow something_new\n",
        ] {
            assert!(acl_grant(&ls(bad)).is_some(), "{bad}");
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_macos_acl_is_found() {
        let run = |args: &[&str]| {
            let out = std::process::Command::new(args[0])
                .args(&args[1..])
                .output();
            let out = out.unwrap();
            assert!(out.status.success(), "{args:?}");
            String::from_utf8(out.stdout).unwrap()
        };
        let file = tempfile::NamedTempFile::new().unwrap();
        let path = file.path().to_str().unwrap();
        assert_eq!(acl_grant(&run(&["/bin/ls", "-lde", path])), None);
        run(&["/bin/chmod", "+a", "everyone allow write", path]);
        assert!(acl_grant(&run(&["/bin/ls", "-lde", path])).is_some());
        // Root's own files, as installed.
        assert_eq!(problems(Path::new("/bin/ls")).unwrap(), [""; 0]);
    }

    /// A file in a temp dir belongs to whoever runs the test, or lies below a
    /// folder everyone can write to when that is root.
    #[test]
    fn a_file_others_can_replace_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("mwsqld");
        assert!(checked(&file).is_err(), "missing");
        std::fs::write(&file, "x").unwrap();
        assert!(!problems(&resolve(&file).unwrap()).unwrap().is_empty());
        assert!(checked(&file).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn windows_own_files_pass() {
        let root = std::env::var("SystemRoot").unwrap();
        let exe = PathBuf::from(root).join(r"System32\svchost.exe");
        let real = checked(&exe).unwrap();
        assert!(real
            .to_string_lossy()
            .eq_ignore_ascii_case(&exe.to_string_lossy()));
        assert!(registered("Schedule").unwrap().is_some());
        assert_eq!(registered("mw-no-such-service").unwrap(), None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn root_owned_path_passes_until_something_in_it_is_writable() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        // SAFETY: geteuid has no preconditions and cannot fail.
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("skipping: needs root");
            return;
        }
        let dir = tempfile::Builder::new()
            .prefix("mw")
            .tempdir_in("/var/lib")
            .unwrap();
        let mode = |p: &Path, m| std::fs::set_permissions(p, PermissionsExt::from_mode(m)).unwrap();
        let sub = dir.path().join("bin");
        std::fs::create_dir(&sub).unwrap();
        let file = sub.join("mwsqld");
        std::fs::write(&file, "x").unwrap();
        for p in [dir.path(), &sub, &file] {
            mode(p, 0o755);
        }
        let links = tempfile::tempdir().unwrap();
        let link = links.path().join("mwsqld");
        symlink(&file, &link).unwrap();
        assert_eq!(checked(&link).unwrap(), file, "registers the real path");
        assert!(problems(&file).unwrap().is_empty());
        assert!(!problems(&link).unwrap().is_empty(), "replaceable link");
        // A link only root can replace is as good as its target.
        let good = dir.path().join("link");
        symlink("bin/../bin/mwsqld", &good).unwrap();
        assert!(problems(&good).unwrap().is_empty());
        symlink(&link, dir.path().join("link2")).unwrap();
        assert!(!problems(&dir.path().join("link2")).unwrap().is_empty());
        // current -> alias/ -> a link others can replace -> bin
        let folder = links.path().join("bin");
        symlink(&sub, &folder).unwrap();
        symlink(&folder, dir.path().join("alias")).unwrap();
        for end in ["", "/", "/.", "//./"] {
            let current = dir.path().join("current");
            symlink(format!("{}/alias{end}", dir.path().display()), &current).unwrap();
            let found = problems(&current.join("mwsqld")).unwrap();
            assert!(!found.is_empty(), "alias{end}");
            std::fs::remove_file(&current).unwrap();
        }
        for p in [dir.path(), &sub, &file] {
            for bad in [0o775, 0o757] {
                mode(p, bad);
                assert_eq!(problems(&file).unwrap().len(), 1, "{} {bad:o}", p.display());
            }
            mode(p, 0o755);
        }
        std::os::unix::fs::chown(&sub, Some(65534), None).unwrap();
        assert!(problems(&file).unwrap()[0].contains("uid 65534"));
    }
}
