#![cfg(feature = "mount")]

use std::{
    fs,
    path::Path,
    process::Command,
    sync::atomic::{AtomicUsize, Ordering},
};

const MOUNTPOINT: &str = "/unused-mountpoint";
const WARNING_URL: &str = "https://age-encryption.org/pq-warning";
const CLASSIC_RECIPIENT: &str = "age1t7rxyev2z3rw82stdlrrepyc39nvn86l5078zqkf5uasdy86jp6svpy7pa";
const CLASSIC_IDENTITY: &str =
    "AGE-SECRET-KEY-1GQ9778VQXMMJVE8SK7J6VT8UJ4HDQAJUVSFCWCM02D8GEWQ72PVQ2Y5J33";
static NEXT_FILE: AtomicUsize = AtomicUsize::new(0);

fn header(tag: &str) -> String {
    format!(
        "age-encryption.org/v1\n-> {tag} Zm9v\nZm9v\n--- AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\nplaintext marker"
    )
}

fn mount(mode: Option<&str>, filename: &Path) -> std::process::Output {
    mount_warnings(mode, None, filename, None)
}

fn mount_warnings(
    mode: Option<&str>,
    warnings: Option<&str>,
    filename: &Path,
    identity: Option<&Path>,
) -> std::process::Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_rage-mount"));
    cmd.arg("-t")
        .arg("tar")
        .arg(filename)
        .arg(MOUNTPOINT)
        .env_remove("AGE_PQC_REQUIRED")
        .env_remove("AGE_PQC_WARNINGS");
    if let Some(mode) = mode {
        cmd.env("AGE_PQC_REQUIRED", mode);
    }
    if let Some(warnings) = warnings {
        cmd.env("AGE_PQC_WARNINGS", warnings);
    }
    if let Some(identity) = identity {
        cmd.arg("-i").arg(identity);
    }
    cmd.output().unwrap()
}

fn with_header<T>(tag: &str, test: impl FnOnce(&Path) -> T) -> T {
    let filename = std::env::temp_dir().join(format!(
        "rage-mount-pqc-{}-{}-{tag}.age",
        std::process::id(),
        NEXT_FILE.fetch_add(1, Ordering::Relaxed)
    ));
    fs::write(&filename, header(tag)).unwrap();
    let result = test(&filename);
    fs::remove_file(filename).unwrap();
    result
}

#[test]
fn strict_mount_rejects_classic_headers_before_loading_identities() {
    for tag in [
        "X25519",
        "p256tag",
        "p256tagv2",
        "ssh-rsa",
        "ssh-ed25519",
        "piv-p256",
        "tpm-ecc",
        "tlock",
        "ledger-k256",
        "gpg-v1",
        "resign-pkesk-v1",
    ] {
        with_header(tag, |filename| {
            let out = mount(Some("YES"), filename);
            assert!(!out.status.success(), "{tag}");
            assert!(out.stdout.is_empty(), "{tag}");
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(stderr.contains("AGE_PQC_REQUIRED"), "{stderr}");
            assert!(stderr.contains(tag), "{stderr}");
            assert!(!stderr.contains("{$stanza}"), "{stderr}");
            assert!(!stderr.contains("plaintext marker"), "{stderr}");
        });
    }
}

#[test]
fn permissive_mount_modes_follow_normal_identity_handling() {
    with_header("X25519", |filename| {
        let baseline = mount(None, filename);
        assert!(!baseline.status.success()); // No identity was provided; mounting cannot start.
        assert!(baseline.stdout.is_empty());
        let stderr = String::from_utf8_lossy(&baseline.stderr);
        assert!(!stderr.contains("AGE_PQC_REQUIRED"), "{stderr}");
        for mode in ["", "ALLOW_INSECURE", "ALLOW_ONLY_DECRYPT"] {
            let out = mount(Some(mode), filename);
            assert_eq!(out.status, baseline.status, "{mode}");
            assert_eq!(out.stderr, baseline.stderr, "{mode}");
            assert_eq!(out.stdout, baseline.stdout, "{mode}");
        }
    });
}

#[test]
fn unknown_stanzas_pass_the_strict_header_check() {
    let baseline = with_header("X25519", |filename| mount(None, filename));
    with_header("unrecognized-recipient", |filename| {
        let out = mount(Some("YES"), filename);
        assert!(!out.status.success()); // No identity was provided.
        assert_eq!(out.stderr, baseline.stderr);
        assert!(out.stdout.is_empty());
    });
}

#[test]
fn invalid_setting_is_rejected_before_opening_the_file() {
    let missing = Path::new("/nonexistent-rage-mount-pqc-input.age");
    for mode in [" ", "yes", "NO", "ALLOW_ONLY_DECRYPT "] {
        let out = mount(Some(mode), missing);
        assert!(!out.status.success(), "{mode:?}");
        assert!(out.stdout.is_empty());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("AGE_PQC_REQUIRED"), "{stderr}");
        assert!(!stderr.contains(missing.to_str().unwrap()), "{stderr}");
    }

    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        let out = Command::new(env!("CARGO_BIN_EXE_rage-mount"))
            .args(["-t", "tar"])
            .arg(missing)
            .arg(MOUNTPOINT)
            .env_remove("AGE_PQC_WARNINGS")
            .env("AGE_PQC_REQUIRED", std::ffi::OsString::from_vec(vec![0xff]))
            .output()
            .unwrap();
        assert!(!out.status.success());
        assert!(out.stdout.is_empty());
        assert!(String::from_utf8_lossy(&out.stderr).contains("AGE_PQC_REQUIRED"));
    }
}

#[test]
fn mount_warns_only_after_opening_a_classic_archive() {
    use std::{io::Write, process::Stdio};
    let dir = std::env::temp_dir().join(format!("rage-pqc-mount-warnings-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let identity = dir.join("identity.txt");
    let archive = dir.join("archive.age");
    fs::write(&identity, CLASSIC_IDENTITY).unwrap();
    let mut tar = tar::Builder::new(Vec::new());
    let data = b"archive contents";
    let mut header = tar::Header::new_gnu();
    header.set_size(data.len() as u64);
    header.set_mode(0o644);
    header.set_uid(0);
    header.set_gid(0);
    header.set_mtime(0);
    header.set_cksum();
    tar.append_data(&mut header, "file.txt", &data[..]).unwrap();
    let plaintext = tar.into_inner().unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_rage"))
        .args(["-r", CLASSIC_RECIPIENT])
        .env_remove("AGE_PQC_REQUIRED")
        .env("AGE_PQC_WARNINGS", "SILENCE_I_KNOW_ITS_NOT_SAFE")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(&plaintext).unwrap();
    let encrypted = child.wait_with_output().unwrap();
    assert!(encrypted.status.success());
    fs::write(&archive, &encrypted.stdout).unwrap();

    for warnings in [
        None,
        Some(""),
        Some("VERBOSE"),
        Some("SILENCE_I_KNOW_ITS_NOT_SAFE"),
    ] {
        let out = mount_warnings(None, warnings, &archive, Some(&identity));
        assert!(!out.status.success()); // The mountpoint does not exist.
        assert!(out.stdout.is_empty());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            stderr.matches(WARNING_URL).count(),
            usize::from(warnings != Some("SILENCE_I_KNOW_ITS_NOT_SAFE")),
            "{stderr}"
        );
        assert!(!stderr.contains(CLASSIC_IDENTITY));
        assert!(!stderr.contains(CLASSIC_RECIPIENT));
        if warnings == Some("VERBOSE") {
            assert!(stderr.contains("X25519"));
        }
        let blocked = mount_warnings(Some("YES"), warnings, &archive, Some(&identity));
        assert!(!blocked.status.success());
        assert!(!String::from_utf8_lossy(&blocked.stderr).contains(WARNING_URL));
    }
    let mut bad_archive = Command::new(env!("CARGO_BIN_EXE_rage"))
        .args(["-r", CLASSIC_RECIPIENT])
        .env_remove("AGE_PQC_REQUIRED")
        .env("AGE_PQC_WARNINGS", "SILENCE_I_KNOW_ITS_NOT_SAFE")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    bad_archive
        .stdin
        .take()
        .unwrap()
        .write_all(b"not a tar archive")
        .unwrap();
    let bad_archive = bad_archive.wait_with_output().unwrap();
    assert!(bad_archive.status.success());
    fs::write(&archive, &bad_archive.stdout).unwrap();
    let failed = mount_warnings(None, Some("VERBOSE"), &archive, Some(&identity));
    assert!(!failed.status.success());
    assert!(!String::from_utf8_lossy(&failed.stderr).contains(WARNING_URL));

    fs::write(&archive, b"not encrypted").unwrap();
    let failed = mount_warnings(None, Some("VERBOSE"), &archive, Some(&identity));
    assert!(!failed.status.success());
    assert!(!String::from_utf8_lossy(&failed.stderr).contains(WARNING_URL));
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn invalid_warning_setting_is_rejected_before_opening_mount_input() {
    let missing = Path::new("/nonexistent-rage-mount-pqc-warning-input.age");
    for value in [" ", "verbose", "NO", "VERBOSE "] {
        let out = mount_warnings(None, Some(value), missing, None);
        assert!(!out.status.success());
        assert!(out.stdout.is_empty());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("AGE_PQC_WARNINGS"));
        assert!(!stderr.contains(WARNING_URL));
        assert!(!stderr.contains(missing.to_str().unwrap()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        let out = Command::new(env!("CARGO_BIN_EXE_rage-mount"))
            .args(["-t", "tar"])
            .arg(missing)
            .arg(MOUNTPOINT)
            .env_remove("AGE_PQC_REQUIRED")
            .env("AGE_PQC_WARNINGS", std::ffi::OsString::from_vec(vec![0xff]))
            .output()
            .unwrap();
        assert!(!out.status.success());
        assert!(out.stdout.is_empty());
        assert!(String::from_utf8_lossy(&out.stderr).contains("AGE_PQC_WARNINGS"));
    }
}
