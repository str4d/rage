# Building Debian packages for rage

## Requirements

```
cargo install cargo-deb
```

## Process

From the workspace root, tell the build script where `cargo deb` expects the
shell completions and manpages:

```sh
RAGE_ASSETS_DIR="$PWD/target/release" cargo deb --package rage
```

For `--target <triple>`, use `target/<triple>/release` instead. If building
separately and packaging with `--no-build`, set `RAGE_ASSETS_DIR` on the
**build** command. Adjust the path if you use a custom Cargo target directory.
Without this variable, `cargo build` generates the files in its `OUT_DIR`.
