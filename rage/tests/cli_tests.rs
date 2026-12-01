#[test]
fn keygen_pq_is_generation_only() {
    use std::process::{Command, Stdio};

    let keygen = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_rage-keygen"))
            .args(args)
            .stdin(Stdio::null())
            .output()
            .unwrap()
    };
    let converted = keygen(&["-y", "tests/cmd/rage/decrypt-stdin-stdout-short.in/key.txt"]);
    assert!(
        converted.status.success(),
        "{}",
        String::from_utf8_lossy(&converted.stderr)
    );
    assert!(converted.stdout.starts_with(b"age1"));
    for flag in ["--pq", "--pq=true", "--pq=false"] {
        let out = keygen(&["-y", flag]);
        assert_eq!(out.status.code(), Some(2), "{flag}");
        assert!(out.stdout.is_empty());
        assert!(keygen(&[flag]).status.success());
    }
}

#[test]
fn cli_tests() {
    let tests = trycmd::TestCases::new();
    // Empty values select the CLI defaults, regardless of the caller's policy.
    tests
        .env("AGE_PQC_REQUIRED", "")
        .env("AGE_PQC_WARNINGS", "");

    tests.case("tests/cmd/*/*.toml");

    #[cfg(unix)]
    tests.case("tests/unix/*/*.toml");

    // `i18n-embed 0.16.0` switched to `sys-locale` for resolving locales, which does not
    // implement environment variable overrides on Windows, Apple, or Android (instead
    // just using OS APIs).
    #[cfg(all(unix, not(any(target_vendor = "apple", target_os = "android"))))]
    tests.case("tests/unix_not_apple_android/*/*.toml");

    #[cfg(not(unix))]
    tests.case("tests/windows/*/*.toml");

    #[cfg(not(feature = "mount"))]
    tests
        .skip("tests/cmd/rage-mount/*.toml")
        .skip("tests/unix_not_apple_android/rage-mount/*.toml");
}

#[cfg(unix)]
#[test]
fn unix_output_file_modes() {
    use std::{
        ffi::OsStr,
        fs,
        os::unix::fs::PermissionsExt,
        path::PathBuf,
        process::{Command, Output},
        time::{SystemTime, UNIX_EPOCH},
    };

    struct TestDir(PathBuf);

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = TestDir(
        std::env::temp_dir().join(format!("rage-output-modes-{}-{unique}", std::process::id())),
    );
    fs::create_dir(&dir.0).unwrap();

    let input = dir.0.join("input.txt");
    let ciphertext = dir.0.join("input.age");
    let plaintext = dir.0.join("plaintext.txt");
    let existing_plaintext = dir.0.join("existing-plaintext.txt");
    let identity = dir.0.join("identity.txt");
    fs::write(&input, b"Test plaintext.\n").unwrap();
    fs::write(
        &identity,
        b"AGE-SECRET-KEY-1SRQGS50G584HFA5JG9D6D9S6639VVHJUE5XHHKJET9DRU76HK4RQP0X5Q3\n",
    )
    .unwrap();

    fn rage(args: &[&OsStr]) -> Output {
        Command::new("/bin/sh")
            .env_remove("AGE_PQC_REQUIRED")
            .env_remove("AGE_PQC_WARNINGS")
            .args(["-c", "umask 027; exec \"$@\"", "sh"])
            .arg(env!("CARGO_BIN_EXE_rage"))
            .args(args)
            .output()
            .unwrap()
    }

    fn assert_success(output: Output) {
        assert!(
            output.status.success(),
            "rage failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    let encrypt = rage(&[
        OsStr::new("--encrypt"),
        OsStr::new("--recipient"),
        OsStr::new("age1g8g50ksmsfxuv4rpyhlnau8tx87y2xz8v4agzs2vltcxlssy2qwqq6qc4t"),
        OsStr::new("--output"),
        ciphertext.as_os_str(),
        input.as_os_str(),
    ]);
    assert_success(encrypt);
    assert_eq!(
        fs::metadata(&ciphertext).unwrap().permissions().mode() & 0o777,
        0o640
    );

    let decrypt = rage(&[
        OsStr::new("--decrypt"),
        OsStr::new("--identity"),
        identity.as_os_str(),
        OsStr::new("--output"),
        plaintext.as_os_str(),
        ciphertext.as_os_str(),
    ]);
    assert_success(decrypt);
    assert_eq!(
        fs::metadata(&plaintext).unwrap().permissions().mode() & 0o777,
        0o600
    );

    fs::write(&existing_plaintext, b"old contents\n").unwrap();
    fs::set_permissions(&existing_plaintext, fs::Permissions::from_mode(0o644)).unwrap();
    let overwrite = rage(&[
        OsStr::new("--decrypt"),
        OsStr::new("--identity"),
        identity.as_os_str(),
        OsStr::new("--output"),
        existing_plaintext.as_os_str(),
        ciphertext.as_os_str(),
    ]);
    assert_success(overwrite);
    assert_eq!(
        fs::metadata(&existing_plaintext)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o644
    );
}
