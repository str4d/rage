use std::{
    fs,
    io::Write,
    process::{Command, Stdio},
};

const CLASSIC_RECIPIENT: &str = "age1t7rxyev2z3rw82stdlrrepyc39nvn86l5078zqkf5uasdy86jp6svpy7pa";
const CLASSIC_IDENTITY: &str =
    "AGE-SECRET-KEY-1GQ9778VQXMMJVE8SK7J6VT8UJ4HDQAJUVSFCWCM02D8GEWQ72PVQ2Y5J33";

fn rage(mode: Option<&str>, args: &[&str], input: &[u8]) -> std::process::Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_rage"));
    cmd.args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd.env_remove("AGE_PQC_REQUIRED");
    if let Some(mode) = mode {
        cmd.env("AGE_PQC_REQUIRED", mode);
    }
    let mut child = cmd.spawn().unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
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
}
