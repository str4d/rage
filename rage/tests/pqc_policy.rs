use std::{
    fs,
    io::{self, Write},
    process::{Command, Stdio},
};

const CLASSIC_RECIPIENT: &str = "age1t7rxyev2z3rw82stdlrrepyc39nvn86l5078zqkf5uasdy86jp6svpy7pa";
const CLASSIC_IDENTITY: &str =
    "AGE-SECRET-KEY-1GQ9778VQXMMJVE8SK7J6VT8UJ4HDQAJUVSFCWCM02D8GEWQ72PVQ2Y5J33";
const PQ_IDENTITY: &str =
    "AGE-SECRET-KEY-PQ-1HZLGZUPT4ETPKDEV8HSGFDCYZ4E522W0A7PU2LHT8EH9W6YLNC3SW78XKG";

const WARNING_URL: &str = "https://age-encryption.org/pq-warning";

fn rage(mode: Option<&str>, args: &[&str], input: &[u8]) -> std::process::Output {
    rage_warnings(mode, None, args, input)
}

fn rage_warnings(
    mode: Option<&str>,
    warnings: Option<&str>,
    args: &[&str],
    input: &[u8],
) -> std::process::Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_rage"));
    cmd.args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_remove("AGE_PQC_REQUIRED")
        .env_remove("AGE_PQC_WARNINGS");
    if let Some(mode) = mode {
        cmd.env("AGE_PQC_REQUIRED", mode);
    }
    if let Some(warnings) = warnings {
        cmd.env("AGE_PQC_WARNINGS", warnings);
    }
    let mut child = cmd.spawn().unwrap();
    // Several cases are rejected before rage reads its input, so it may exit before this write
    // completes. The resulting broken pipe is expected; the tests check the exit status and stderr.
    match child.stdin.take().unwrap().write_all(input) {
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => {}
        res => res.unwrap(),
    }
    child.wait_with_output().unwrap()
}

#[test]
fn strict_encryption_rejects_classic_without_output() {
    for mode in ["YES", "ALLOW_ONLY_DECRYPT"] {
        let out = rage(Some(mode), &["-r", CLASSIC_RECIPIENT], b"secret");
        assert!(!out.status.success());
        assert!(out.stdout.is_empty());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("AGE_PQC_REQUIRED"), "{stderr}");
        assert!(!stderr.contains(CLASSIC_RECIPIENT), "{stderr}");
        assert!(!stderr.contains("{$recipient}"), "{stderr}");
        assert!(!stderr.contains(CLASSIC_IDENTITY), "{stderr}");
        assert!(!stderr.contains("secret"), "{stderr}");
    }
    for mode in [None, Some(""), Some("ALLOW_INSECURE")] {
        let out = rage(mode, &["-r", CLASSIC_RECIPIENT], b"secret");
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.stdout.starts_with(b"age-encryption.org/v1\n"));
        assert_eq!(
            String::from_utf8_lossy(&out.stderr)
                .matches(WARNING_URL)
                .count(),
            1
        );
    }
}

#[test]
fn strict_encryption_errors_do_not_leak_recipient_file_contents() {
    let dir = std::env::temp_dir().join(format!("rage-pqc-sources-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let recipients_file = dir.join("recipients.txt");
    let identity_file = dir.join("identity.txt");
    fs::write(
        &recipients_file,
        format!("# PRIVATE FILE NOTE\n{CLASSIC_RECIPIENT}\n"),
    )
    .unwrap();
    fs::write(
        &identity_file,
        format!("# PRIVATE FILE NOTE\n{CLASSIC_IDENTITY}\n"),
    )
    .unwrap();

    for (flag, path) in [("-R", &recipients_file), ("-i", &identity_file)] {
        let out = rage(
            Some("YES"),
            &["-e", flag, path.to_str().unwrap()],
            b"plaintext input",
        );
        assert!(!out.status.success());
        assert!(out.stdout.is_empty());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("AGE_PQC_REQUIRED"), "{stderr}");
        assert!(!stderr.contains(CLASSIC_RECIPIENT), "{stderr}");
        assert!(!stderr.contains(path.to_str().unwrap()), "{stderr}");
        assert!(!stderr.contains("PRIVATE FILE NOTE"), "{stderr}");
        assert!(!stderr.contains(CLASSIC_IDENTITY), "{stderr}");
        assert!(!stderr.contains("plaintext input"), "{stderr}");
        assert!(!stderr.contains("{$recipient}"), "{stderr}");
    }
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn invalid_setting_rejected_before_output_or_input() {
    for mode in [" ", "yes", "NO", "ALLOW_ONLY_DECRYPT "] {
        let out = rage(Some(mode), &["-r", CLASSIC_RECIPIENT], b"secret");
        assert!(!out.status.success());
        assert!(out.stdout.is_empty());
        assert!(String::from_utf8_lossy(&out.stderr).contains("AGE_PQC_REQUIRED"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        let out = Command::new(env!("CARGO_BIN_EXE_rage"))
            .env_remove("AGE_PQC_WARNINGS")
            .env("AGE_PQC_REQUIRED", std::ffi::OsString::from_vec(vec![0xff]))
            .arg("-d")
            .output()
            .unwrap();
        assert!(!out.status.success());
        assert!(out.stdout.is_empty());
        assert!(String::from_utf8_lossy(&out.stderr).contains("AGE_PQC_REQUIRED"));
    }
}

#[test]
fn strict_decryption_names_each_new_classic_stanza_without_plaintext() {
    for tag in [
        "tpm-ecc",
        "tlock",
        "ledger-k256",
        "gpg-v1",
        "resign-pkesk-v1",
    ] {
        let header = format!(
            "age-encryption.org/v1\n-> {tag} Zm9v\nZm9v\n--- AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\nplaintext marker"
        );
        let out = rage(Some("YES"), &["-d"], header.as_bytes());
        assert!(!out.status.success());
        assert!(out.stdout.is_empty());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains(tag), "{stderr}");
        assert!(!stderr.contains("{$stanza}"), "{stderr}");
        assert!(!stderr.contains("plaintext marker"), "{stderr}");
    }
}

#[test]
fn strict_decryption_rejects_classic_before_plaintext() {
    let encrypted = rage(None, &["-r", CLASSIC_RECIPIENT], b"secret");
    assert!(encrypted.status.success());
    let out = rage(Some("YES"), &["-d"], &encrypted.stdout);
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("X25519"), "{stderr}");
    assert!(!stderr.contains("{$stanza}"), "{stderr}");
    assert!(!stderr.contains("secret"), "{stderr}");

    let encrypted_file =
        std::env::temp_dir().join(format!("rage-pqc-policy-{}.age", std::process::id()));
    fs::write(&encrypted_file, encrypted.stdout).unwrap();
    let out = rage(
        Some("ALLOW_ONLY_DECRYPT"),
        &["-d", "-i", "-", encrypted_file.to_str().unwrap()],
        CLASSIC_IDENTITY.as_bytes(),
    );
    fs::remove_file(encrypted_file).unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.stdout, b"secret");
    assert_eq!(
        String::from_utf8_lossy(&out.stderr)
            .matches(WARNING_URL)
            .count(),
        1
    );
}

#[test]
fn warning_controls_and_successful_decryption() {
    let args = ["-r", CLASSIC_RECIPIENT, "-r", CLASSIC_RECIPIENT];
    let encrypted = rage(None, &args, b"secret");
    assert!(encrypted.status.success());
    let default_warning = String::from_utf8_lossy(&encrypted.stderr);
    assert_eq!(default_warning.matches(WARNING_URL).count(), 1);
    for warnings in ["", "VERBOSE", "SILENCE_I_KNOW_ITS_NOT_SAFE"] {
        let out = rage_warnings(None, Some(warnings), &args, b"secret");
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        match warnings {
            "" => assert_eq!(stderr, default_warning),
            "VERBOSE" => {
                let detail = stderr.strip_prefix(default_warning.as_ref()).unwrap();
                assert!(!detail.trim().is_empty());
                assert!(!detail.contains(WARNING_URL));
            }
            "SILENCE_I_KNOW_ITS_NOT_SAFE" => assert!(stderr.is_empty()),
            _ => unreachable!(),
        }
        assert!(!stderr.contains(CLASSIC_RECIPIENT));
        assert!(!stderr.contains("secret"));
    }
    let path = std::env::temp_dir().join(format!("rage-pqc-warning-{}.age", std::process::id()));
    fs::write(&path, &encrypted.stdout).unwrap();
    for warnings in [
        None,
        Some(""),
        Some("VERBOSE"),
        Some("SILENCE_I_KNOW_ITS_NOT_SAFE"),
    ] {
        let out = rage_warnings(
            None,
            warnings,
            &["-d", "-i", "-", path.to_str().unwrap()],
            CLASSIC_IDENTITY.as_bytes(),
        );
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(out.stdout, b"secret");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            stderr.matches(WARNING_URL).count(),
            usize::from(warnings != Some("SILENCE_I_KNOW_ITS_NOT_SAFE"))
        );
        assert!(!stderr.contains(CLASSIC_IDENTITY));
        if warnings == Some("VERBOSE") {
            assert!(stderr.contains("X25519"));
        }
    }
    fs::remove_file(path).unwrap();
}

#[test]
fn strict_decryption_ignores_unknown_stanzas_without_warning() {
    // The CCTV fixture has a grease stanza on either side of the matching PQ stanza.
    let fixture = fs::read("../age/tests/testdata/testkit/hybrid_grease").unwrap();
    let start = fixture.windows(2).position(|w| w == b"\n\n").unwrap() + 2;
    let path =
        std::env::temp_dir().join(format!("rage-pqc-hybrid-grease-{}.age", std::process::id()));
    fs::write(&path, &fixture[start..]).unwrap();
    let out = rage_warnings(
        Some("YES"),
        Some("VERBOSE"),
        &["-d", "-i", "-", path.to_str().unwrap()],
        PQ_IDENTITY.as_bytes(),
    );
    fs::remove_file(path).unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.stdout, b"age");
    assert!(out.stderr.is_empty());
}

#[test]
fn postquantum_files_do_not_warn() {
    let dir = std::env::temp_dir().join(format!("rage-pqc-warning-pq-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let identity = dir.join("identity.txt");
    let ciphertext = dir.join("ciphertext.age");
    fs::write(&identity, PQ_IDENTITY).unwrap();
    let out = rage_warnings(
        Some("YES"),
        Some("VERBOSE"),
        &["-e", "-i", identity.to_str().unwrap()],
        b"secret",
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.stderr.is_empty());
    fs::write(&ciphertext, &out.stdout).unwrap();
    let out = rage_warnings(
        Some("YES"),
        Some("VERBOSE"),
        &[
            "-d",
            "-i",
            identity.to_str().unwrap(),
            ciphertext.to_str().unwrap(),
        ],
        b"",
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.stdout, b"secret");
    assert!(out.stderr.is_empty());
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn warnings_never_replace_errors() {
    for warnings in [None, Some("VERBOSE"), Some("SILENCE_I_KNOW_ITS_NOT_SAFE")] {
        let out = rage_warnings(Some("YES"), warnings, &["-r", CLASSIC_RECIPIENT], b"secret");
        assert!(!out.status.success());
        assert!(out.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&out.stderr).contains(WARNING_URL));
        let out = rage_warnings(
            None,
            warnings,
            &[
                "-r",
                CLASSIC_RECIPIENT,
                "-o",
                "/nonexistent-rage-pqc-warning-directory/out.age",
            ],
            b"secret",
        );
        assert!(!out.status.success());
        assert!(!String::from_utf8_lossy(&out.stderr).contains(WARNING_URL));
        #[cfg(unix)]
        {
            let out = rage_warnings(
                None,
                warnings,
                &["-r", CLASSIC_RECIPIENT, "-o", "/dev/full"],
                b"secret",
            );
            assert!(!out.status.success());
            assert!(!String::from_utf8_lossy(&out.stderr).contains(WARNING_URL));
        }
        let out = rage_warnings(
            None,
            warnings,
            &["-d", "-i", "-"],
            CLASSIC_IDENTITY.as_bytes(),
        );
        assert!(!out.status.success());
        assert!(!String::from_utf8_lossy(&out.stderr).contains(WARNING_URL));
    }
    let dir = std::env::temp_dir().join(format!("rage-pqc-failed-decrypt-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let ciphertext = dir.join("ciphertext.age");
    let identity = dir.join("identity.txt");
    fs::write(&identity, CLASSIC_IDENTITY).unwrap();
    let encrypted = rage_warnings(
        None,
        Some("SILENCE_I_KNOW_ITS_NOT_SAFE"),
        &["-r", CLASSIC_RECIPIENT],
        b"secret",
    );
    assert!(encrypted.status.success());
    fs::write(&ciphertext, &encrypted.stdout).unwrap();
    #[cfg(unix)]
    {
        let out = rage_warnings(
            None,
            Some("VERBOSE"),
            &[
                "-d",
                "-i",
                identity.to_str().unwrap(),
                "-o",
                "/dev/full",
                ciphertext.to_str().unwrap(),
            ],
            b"",
        );
        // The warning precedes the plaintext, so it is still emitted when writing the
        // plaintext then fails; the failure is reported after it.
        assert!(!out.status.success());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(stderr.matches(WARNING_URL).count(), 1);
        assert!(stderr.find(WARNING_URL) < stderr.find("Error"), "{stderr}");
    }
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn invalid_warning_setting_is_rejected_before_io() {
    for value in [" ", "verbose", "NO", "VERBOSE "] {
        let out = rage_warnings(None, Some(value), &["-r", CLASSIC_RECIPIENT], b"secret");
        assert!(!out.status.success());
        assert!(out.stdout.is_empty());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("AGE_PQC_WARNINGS"));
        assert!(!stderr.contains(WARNING_URL));
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        let out = Command::new(env!("CARGO_BIN_EXE_rage"))
            .env_remove("AGE_PQC_REQUIRED")
            .env("AGE_PQC_WARNINGS", std::ffi::OsString::from_vec(vec![0xff]))
            .args(["-r", CLASSIC_RECIPIENT])
            .output()
            .unwrap();
        assert!(!out.status.success());
        assert!(out.stdout.is_empty());
        assert!(String::from_utf8_lossy(&out.stderr).contains("AGE_PQC_WARNINGS"));
    }
}
