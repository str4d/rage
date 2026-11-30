#![cfg(feature = "mount")]

use std::{
    fs,
    path::Path,
    process::Command,
    sync::atomic::{AtomicUsize, Ordering},
};

const MOUNTPOINT: &str = "/unused-mountpoint";
static NEXT_FILE: AtomicUsize = AtomicUsize::new(0);

fn header(tag: &str) -> String {
    format!(
        "age-encryption.org/v1\n-> {tag} Zm9v\nZm9v\n--- AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\nplaintext marker"
    )
}

fn mount(mode: Option<&str>, filename: &Path) -> std::process::Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_rage-mount"));
    cmd.arg("-t")
        .arg("tar")
        .arg(filename)
        .arg(MOUNTPOINT)
        .env_remove("AGE_PQC_REQUIRED");
    if let Some(mode) = mode {
        cmd.env("AGE_PQC_REQUIRED", mode);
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
            .env("AGE_PQC_REQUIRED", std::ffi::OsString::from_vec(vec![0xff]))
            .output()
            .unwrap();
        assert!(!out.status.success());
        assert!(out.stdout.is_empty());
        assert!(String::from_utf8_lossy(&out.stderr).contains("AGE_PQC_REQUIRED"));
    }
}
