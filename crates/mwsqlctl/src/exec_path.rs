//! Whether only root (Administrators on Windows) can replace a binary. The
//! service runs `mwsqld` from where it was put, so whoever can replace that
//! file, or a folder above it, gets the database logins.
//!
//! Not covered: ACLs on macOS. On Linux an ACL that lets someone write shows up
//! as the group's write bit, which is checked.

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

/// Who else can replace `real`, a path from [`resolve`]: one line per file or
/// folder. Empty if only root can.
pub fn problems(real: &Path) -> Result<Vec<String>> {
    let mut found = Vec::new();
    for (depth, p) in real.ancestors().enumerate() {
        let why = who_else(p, depth).with_context(|| format!("check {}", p.display()))?;
        found.extend(why.map(|w| format!("{}: {w}", p.display())));
    }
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
        format!(
            "Put the binaries in a folder only root can write to, and use them from there:\n  \
             sudo install -m 0755 \"{dir}\"/mwsql* /usr/local/bin/\n\
             If they are there already, fix each path listed above:\n  \
             sudo chown 0:0 \"<path>\"; sudo chmod go-w \"<path>\""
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
    } else {
        None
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
unsafe fn account(sid: windows_sys::Win32::Security::PSID) -> String {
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
            Ok(Some(command_exe(text.trim_end_matches('\0')).into()))
        }
        ERROR_FILE_NOT_FOUND => Ok(None),
        e => Err(std::io::Error::from_raw_os_error(e as i32))
            .with_context(|| format!("read the path of the {service_name} service")),
    }
}

/// The program in a service's command line.
#[cfg(any(windows, test))]
fn command_exe(command: &str) -> &str {
    let c = command.trim();
    if let Some(quoted) = c.strip_prefix('"') {
        return quoted.split('"').next().unwrap_or(quoted);
    }
    match c.to_ascii_lowercase().find(".exe") {
        Some(i) => &c[..i + 4],
        None => c.split_whitespace().next().unwrap_or(c),
    }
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
                r"C:\Program Files\m\mwsqld.exe",
            ),
            (r"C:\My Tools\mwsqld.EXE service", r"C:\My Tools\mwsqld.EXE"),
            (r"C:\m\mwsqld service", r"C:\m\mwsqld"),
        ] {
            assert_eq!(command_exe(line), exe);
        }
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
            .tempdir_in("/opt")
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
