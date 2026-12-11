//! `mwsqlctl doctor`: run as the account an AI agent uses, it looks for ways
//! around middleWHERE that this account has. It changes nothing and sends no
//! secret. Finding none does not prove there is none.

use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

use mw_core::control::Request;
use mw_core::state::{default_user_state_dir, CONFIG_FILE_NAME};

use crate::control_client::{self, CallError};
use crate::{exec_path, ops};

/// For each probe: a hung `sudo` or network folder is an answer of its own.
const PROBE_LIMIT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, PartialEq)]
enum Finding {
    Ok(String),
    Unsafe(String),
    Unknown(String),
}
use Finding::{Ok as Fine, Unknown, Unsafe};

/// Print every check and return the exit code: 1 if something is unsafe, else 2
/// if something could not be checked, else 0.
pub fn run(service_name: &str, state_dir: &Path) -> i32 {
    let (svc, dir) = (service_name.to_string(), state_dir.to_path_buf());
    let probes: Vec<(&str, Probe)> = vec![
        ("the admin channel", {
            let (svc, dir) = (svc.clone(), dir.clone());
            Box::new(move || vec![admin_channel(&svc, &dir)])
        }),
        ("this account's rights", Box::new(rights)),
        ("sudo", Box::new(|| sudo().into_iter().collect())),
        (
            "a per-user install",
            Box::new(|| vec![per_user(&default_user_state_dir())]),
        ),
        ("the service's files", Box::new(move || secrets(&dir))),
        (
            "the service's mwsqld",
            Box::new(move || {
                vec![match service_exe(&svc) {
                    Ok(exe) => replaceable("the service's mwsqld", &exe),
                    Err(why) => Unknown(format!("which mwsqld the service runs: {why}")),
                }]
            }),
        ),
        (
            "this mwsqlctl",
            Box::new(|| {
                vec![match std::env::current_exe() {
                    Ok(me) => replaceable("this mwsqlctl", &me),
                    Err(e) => Unknown(format!("where this mwsqlctl is: {e}")),
                }]
            }),
        ),
    ];

    println!("Run this as the account the AI agent uses. It changes nothing.\n");
    let mut all = Vec::new();
    for (what, probe) in probes {
        for f in within(PROBE_LIMIT, what, probe) {
            match &f {
                Fine(t) => println!("ok       {t}"),
                Unsafe(t) => println!("UNSAFE   {t}"),
                Unknown(t) => println!("unknown  {t}"),
            }
            all.push(f);
        }
    }
    println!(
        "\nNot checked: other copies of the database login this account can read (.env files,\n\
         ~/.my.cnf, ~/.pgpass, shell history, the agent's own config), and what the database\n\
         account may do. See \"Safe setup for AI agents\" in the README.{}",
        if cfg!(unix) {
            "\nA sudo rule that asks for a password, or is for another command, is not found."
        } else {
            ""
        }
    );
    let code = exit_code(&all);
    println!(
        "\n{}",
        match code {
            0 => "Nothing unsafe found.",
            1 => "UNSAFE: an agent under this account can get around middleWHERE.",
            _ => "Nothing unsafe found, but not everything could be checked.",
        }
    );
    code
}

fn exit_code(all: &[Finding]) -> i32 {
    if all.iter().any(|f| matches!(f, Unsafe(_))) {
        1
    } else if all.iter().any(|f| matches!(f, Unknown(_))) {
        2
    } else {
        0
    }
}

type Probe = Box<dyn FnOnce() -> Vec<Finding> + Send>;

/// A probe that takes too long is left behind; the process ends soon after.
fn within(limit: Duration, what: &str, probe: Probe) -> Vec<Finding> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || tx.send(probe()));
    rx.recv_timeout(limit).unwrap_or_else(|_| {
        vec![Unknown(format!(
            "{what}: no answer in {}s",
            limit.as_secs()
        ))]
    })
}

fn admin_channel(service_name: &str, state_dir: &Path) -> Finding {
    // The service logs this as one audit line.
    match control_client::call(service_name, state_dir, &Request::Status) {
        Ok(_) => Unsafe(
            "this account can administer middleWHERE: turn read-only off, redirect the logins"
                .into(),
        ),
        Err(CallError::Denied(_)) => {
            Fine("the service refuses to be administered from here".into())
        }
        Err(CallError::Unreachable(_)) => {
            Unknown("whether the service can be administered from here: it is not running".into())
        }
        Err(CallError::Failed(e)) => Unknown(format!(
            "whether the service can be administered from here: {e:#}"
        )),
    }
}

/// Groups that are root in all but name, or administer middleWHERE.
#[cfg(unix)]
const ROOT_GROUPS: [&str; 10] = [
    "root",
    "sudo",
    "wheel",
    "admin",
    "disk",
    "docker",
    "lxd",
    "incus",
    "incus-admin",
    crate::installer::ADMIN_GROUP,
];

#[cfg(unix)]
fn rights() -> Vec<Finding> {
    if crate::service::is_root() {
        return vec![Unsafe(
            "this is root; run doctor as the account the agent uses".into(),
        )];
    }
    // This session's groups, then those of the next login.
    let Some(user) = output("/usr/bin/id", &["-un"]) else {
        return vec![Unknown("this account's groups: /usr/bin/id failed".into())];
    };
    match (
        output("/usr/bin/id", &["-Gn"]),
        output("/usr/bin/id", &["-Gn", user.trim()]),
    ) {
        (Some(now), Some(next)) => vec![groups(&format!("{now} {next}"))],
        _ => vec![Unknown("this account's groups: /usr/bin/id failed".into())],
    }
}

#[cfg(unix)]
fn groups(names: &str) -> Finding {
    let mut bad: Vec<&str> = names
        .split_whitespace()
        .filter(|g| ROOT_GROUPS.contains(g))
        .collect();
    bad.sort_unstable();
    bad.dedup();
    if bad.is_empty() {
        Fine("this account is in no administrators' group".into())
    } else {
        Unsafe(format!("this account is in: {}", bad.join(", ")))
    }
}

#[cfg(windows)]
fn rights() -> Vec<Finding> {
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    let whoami = format!(r"{root}\System32\whoami.exe");
    let (Some(csv), Some(user)) = (
        output(&whoami, &["/groups", "/fo", "csv", "/nh"]),
        output(&whoami, &[]),
    ) else {
        return vec![Unknown("this account's groups: whoami failed".into())];
    };
    let now = groups(&csv);
    if !matches!(now, Fine(_)) {
        return vec![now];
    }
    // The token has the groups of the last login, the next one gets these.
    match (next_login_groups(user.trim()), administrators()) {
        (Ok(next), Some(admins)) => {
            let bad = |g: &&String| {
                g.eq_ignore_ascii_case(&admins)
                    || g.eq_ignore_ascii_case(crate::installer::ADMIN_GROUP)
            };
            vec![match next.iter().find(bad) {
                Some(g) => Unsafe(format!("this account is in {g} from its next login on")),
                None => now,
            }]
        }
        (Err(e), _) => vec![Unknown(format!("this account's groups after a login: {e}"))],
        (_, None) => vec![Unknown("the name of the Administrators group".into())],
    }
}

/// The local groups of `DOMAIN\user`, also through other groups.
#[cfg(windows)]
fn next_login_groups(user: &str) -> std::io::Result<Vec<String>> {
    use windows_sys::Win32::NetworkManagement::NetManagement::{
        NetApiBufferFree, NetUserGetLocalGroups, LG_INCLUDE_INDIRECT, LOCALGROUP_USERS_INFO_0,
        MAX_PREFERRED_LENGTH,
    };
    let wide: Vec<u16> = user.encode_utf16().chain([0]).collect();
    let mut buf: *mut u8 = std::ptr::null_mut();
    let (mut read, mut total) = (0, 0);
    // SAFETY: `wide` is NUL-terminated and the out pointers are valid.
    let rc = unsafe {
        NetUserGetLocalGroups(
            std::ptr::null(),
            wide.as_ptr(),
            0,
            LG_INCLUDE_INDIRECT,
            &mut buf,
            MAX_PREFERRED_LENGTH,
            &mut read,
            &mut total,
        )
    };
    let mut names = Vec::new();
    if rc == 0 && !buf.is_null() {
        // SAFETY: `buf` holds `read` entries, each with a NUL-terminated name.
        unsafe {
            let rows =
                std::slice::from_raw_parts(buf as *const LOCALGROUP_USERS_INFO_0, read as usize);
            for r in rows {
                let len = (0..).take_while(|&i| *r.lgrui0_name.add(i) != 0).count();
                let name = std::slice::from_raw_parts(r.lgrui0_name, len);
                names.push(String::from_utf16_lossy(name));
            }
        }
    }
    if !buf.is_null() {
        // SAFETY: allocated by the call above, and no longer used.
        unsafe { NetApiBufferFree(buf.cast()) };
    }
    match rc {
        0 => Ok(names),
        e => Err(std::io::Error::from_raw_os_error(e as i32)),
    }
}

/// What the Administrators group is called in this Windows' language.
#[cfg(windows)]
fn administrators() -> Option<String> {
    use windows_sys::Win32::Security::{CreateWellKnownSid, WinBuiltinAdministratorsSid};
    let mut sid = [0u32; 17];
    let mut size = std::mem::size_of_val(&sid) as u32;
    // SAFETY: `sid` is valid for `size` bytes, the maximum size of a SID, and
    // holds one afterwards.
    unsafe {
        let p = sid.as_mut_ptr().cast();
        if CreateWellKnownSid(
            WinBuiltinAdministratorsSid,
            std::ptr::null_mut(),
            p,
            &mut size,
        ) == 0
        {
            return None;
        }
        exec_path::account(p)
            .rsplit_once('\\')
            .map(|(_, name)| name.to_string())
    }
}

/// The SID is there without elevation too, marked "for deny only".
#[cfg(windows)]
fn groups(csv: &str) -> Finding {
    if csv.contains("\"S-1-5-32-544\"") {
        Unsafe("this account is in Administrators (elevated or not)".into())
    } else if csv.contains(&format!("\\{}\"", crate::installer::ADMIN_GROUP)) {
        Unsafe(format!(
            "this account is in {}",
            crate::installer::ADMIN_GROUP
        ))
    } else if csv.contains("\"S-1-") {
        Fine("this account is in no administrators' group".into())
    } else {
        Unknown("this account's groups: whoami listed none".into())
    }
}

/// Passwordless, or a password typed a moment ago.
fn sudo() -> Option<Finding> {
    if !cfg!(unix) {
        return None;
    }
    let status = Command::new("sudo")
        .args(["-n", "true"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    Some(match status {
        Ok(s) if s.success() => Unsafe("sudo works here without a password".into()),
        Ok(_) => Fine("sudo does not work here without a password".into()),
        Err(e) if e.kind() == ErrorKind::NotFound => Fine("there is no sudo".into()),
        Err(e) => Unknown(format!("whether sudo works here: {e}")),
    })
}

fn per_user(dir: &Path) -> Finding {
    if ops::is_initialized(dir) {
        Unsafe(format!(
            "this account has a per-user install with its own logins: {}",
            dir.display()
        ))
    } else {
        Fine("this account has no per-user install".into())
    }
}

fn secrets(dir: &Path) -> Vec<Finding> {
    [CONFIG_FILE_NAME, "master.key"]
        .iter()
        .map(|name| {
            let p = dir.join(name);
            match std::fs::File::open(&p) {
                Ok(_) => Unsafe(format!("this account can read {}", p.display())),
                Err(e) if e.kind() == ErrorKind::PermissionDenied => {
                    Fine(format!("this account cannot read {}", p.display()))
                }
                Err(e) => Unknown(format!("{}: {e}", p.display())),
            }
        })
        .collect()
}

fn replaceable(what: &str, exe: &Path) -> Finding {
    // As registered, not as resolved: a symlink on the way can be replaced too.
    match exec_path::resolve(exe).and_then(|_| exec_path::problems(exe)) {
        Ok(p) if p.is_empty() => Fine(format!("only an administrator can replace {what}")),
        Ok(p) => Unsafe(replace_report(what, &p, my_uid())),
        Err(e) => Unknown(format!("who can replace {what}: {e:#}")),
    }
}

#[cfg(unix)]
fn my_uid() -> Option<u32> {
    // SAFETY: geteuid has no preconditions and cannot fail.
    Some(unsafe { libc::geteuid() })
}

#[cfg(not(unix))]
fn my_uid() -> Option<u32> {
    None
}

/// Paths owned by `uid` (see `exec_path::who_else`) get their own heading.
fn replace_report(what: &str, found: &[String], uid: Option<u32>) -> String {
    let mine = uid.map(|u| format!(": owned by uid {u}, not root"));
    let (own, others): (Vec<&String>, Vec<&String>) = found
        .iter()
        .partition(|l| mine.as_ref().is_some_and(|m| l.ends_with(m.as_str())));
    let section = |heading: &str, lines: Vec<&String>| {
        let lines: Vec<&str> = lines.into_iter().map(String::as_str).collect();
        (!lines.is_empty()).then(|| {
            format!(
                "{what} {heading}:\n           {}",
                lines.join("\n           ")
            )
        })
    };
    [
        section("can be replaced by others", others),
        section(
            "can be replaced by this account (and so by an agent running as it)",
            own,
        ),
    ]
    .into_iter()
    .flatten()
    .collect::<Vec<_>>()
    .join("\n         ")
}

#[cfg(windows)]
fn service_exe(service_name: &str) -> Result<PathBuf, String> {
    match exec_path::registered(service_name) {
        Ok(Some(p)) => Ok(p),
        Ok(None) => Err(format!("there is no {service_name} service")),
        Err(e) => Err(format!("{e:#}")),
    }
}

#[cfg(not(windows))]
fn service_exe(service_name: &str) -> Result<PathBuf, String> {
    let none = || format!("there is no {service_name} service");
    if cfg!(target_os = "macos") {
        let plist = format!("/Library/LaunchDaemons/com.middlewhere.{service_name}.plist");
        let text = std::fs::read_to_string(&plist).map_err(|e| format!("{plist}: {e}"))?;
        return plist_exe(&text).map(Into::into).ok_or_else(none);
    }
    let unit = format!("{service_name}.service");
    let show = output("systemctl", &["show", "-p", "ExecStart", "--value", &unit])
        .ok_or("systemctl failed")?;
    systemd_exe(&show).map(Into::into).ok_or_else(none)
}

/// `{ path=/usr/local/bin/mwsqld ; argv[]=... }`; empty for an unknown unit.
#[cfg(any(not(windows), test))]
fn systemd_exe(show: &str) -> Option<&str> {
    show.split_once("path=")?.1.split(" ;").next()
}

#[cfg(any(not(windows), test))]
fn plist_exe(plist: &str) -> Option<&str> {
    let args = plist.split_once("<key>ProgramArguments</key>")?.1;
    args.split_once("<string>")?.1.split("</string>").next()
}

fn output(program: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::installer::{launchd_plist, InstallParams};

    #[test]
    fn unsafe_wins_over_unknown_in_the_exit_code() {
        let (f, u, k) = (
            Fine(String::new()),
            Unsafe(String::new()),
            Unknown(String::new()),
        );
        assert_eq!(exit_code(std::slice::from_ref(&f)), 0);
        assert_eq!(exit_code(&[f.clone(), k.clone()]), 2);
        assert_eq!(exit_code(&[k, u, f]), 1);
    }

    #[test]
    fn a_probe_that_hangs_or_dies_is_unknown() {
        let limit = Duration::from_millis(50);
        let hang: Probe = Box::new(|| {
            std::thread::sleep(Duration::from_secs(5));
            vec![Fine(String::new())]
        });
        assert!(matches!(within(limit, "x", hang)[..], [Unknown(_)]));
        let limit = Duration::from_secs(5);
        let die: Probe = Box::new(|| panic!("expected in this test"));
        assert!(matches!(within(limit, "x", die)[..], [Unknown(_)]));
    }

    #[test]
    fn files_this_account_can_open_are_unsafe() {
        let dir = tempfile::tempdir().unwrap();
        assert!(matches!(per_user(dir.path()), Fine(_)));
        assert!(matches!(secrets(dir.path())[..], [Unknown(_), Unknown(_)]));
        std::fs::write(dir.path().join(CONFIG_FILE_NAME), "x").unwrap();
        assert!(matches!(per_user(dir.path()), Unsafe(_)));
        assert!(matches!(secrets(dir.path())[..], [Unsafe(_), Unknown(_)]));
        let exe = dir.path().join(CONFIG_FILE_NAME);
        assert!(matches!(replaceable("it", &exe), Unsafe(_)));
        assert!(matches!(
            replaceable("it", &dir.path().join("gone")),
            Unknown(_)
        ));
    }

    #[test]
    fn own_paths_are_reported_apart_from_others() {
        let found = [
            "/a/b: owned by uid 1000, not root".to_string(),
            "/a: writable by group or others (mode 0775)".to_string(),
        ];
        let r = replace_report("it", &found, Some(1000));
        assert!(r.contains("it can be replaced by this account (and so by an agent running as it):\n           /a/b:"));
        assert!(r.contains("it can be replaced by others:\n           /a:"));
        let r = replace_report("it", &found, Some(1001));
        assert!(!r.contains("this account"));
        assert!(r.contains("can be replaced by others:\n           /a/b:"));
    }

    #[test]
    fn administrators_groups_are_unsafe() {
        #[cfg(unix)]
        let (bad, good) = (
            ["plain docker", "x middlewhere-admins", "wheel"],
            "plain users dockers",
        );
        #[cfg(windows)]
        let (bad, good) = (
            [
                r#""BUILTIN\Administradores","Alias","S-1-5-32-544","only deny""#,
                r#""PC\middlewhere-admins","Alias","S-1-5-21-1-2-3-1001","x""#,
                r#""Everyone","x","S-1-1-0","x""BUILTIN\A","Alias","S-1-5-32-544","x""#,
            ],
            r#""BUILTIN\Users","Alias","S-1-5-32-545","x""#,
        );
        for b in bad {
            assert!(matches!(groups(b), Unsafe(_)), "{b}");
        }
        assert!(matches!(groups(good), Fine(_)));
    }

    #[cfg(windows)]
    #[test]
    fn the_next_logins_groups_can_be_read() {
        let user = output("whoami", &[]).unwrap();
        assert!(!next_login_groups(user.trim()).unwrap().is_empty());
        assert!(next_login_groups("mw-no-such-user").is_err());
        assert!(administrators().is_some());
    }

    #[test]
    fn the_services_program_is_found() {
        let show = "{ path=/usr/local/bin/mwsqld ; argv[]=/usr/local/bin/mwsqld run ; pid=0 }\n";
        assert_eq!(systemd_exe(show), Some("/usr/local/bin/mwsqld"));
        assert_eq!(systemd_exe("\n"), None);
        let plist = launchd_plist(&InstallParams::new("mwsqld", "/opt/m w/mwsqld", "/s"));
        assert_eq!(plist_exe(&plist), Some("/opt/m w/mwsqld"));
    }
}
