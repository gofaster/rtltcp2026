use std::process::Command;

fn main() {
    // Link librtlsdr (>= 0.6.0, for rtlsdr_set_bias_tee). See src/device.rs.
    pkg_config::Config::new()
        .atleast_version("0.6.0")
        .probe("librtlsdr")
        .expect("librtlsdr >= 0.6.0 not found via pkg-config (install librtlsdr-dev)");

    set_version();
}

/// Set RTLTCP_VERSION, shown by --version, to the git tag the binary is built
/// from: "v0.11.0" on a tagged commit, "v0.11.0-2-gabc1234" two commits after
/// it. Falls back to the Cargo.toml version when there is no git or no tag
/// (e.g. a build from a crates.io package).
fn set_version() {
    let cargo_version = std::env::var("CARGO_PKG_VERSION").unwrap();

    // A CI build of a pushed tag (the CD workflow) names the tag directly; a
    // shallow checkout may not have it available to `git describe`.
    println!("cargo:rerun-if-env-changed=GITHUB_REF_TYPE");
    println!("cargo:rerun-if-env-changed=GITHUB_REF_NAME");
    let ci_tag = match (
        std::env::var("GITHUB_REF_TYPE").as_deref(),
        std::env::var("GITHUB_REF_NAME"),
    ) {
        (Ok("tag"), Ok(name)) => Some(name),
        _ => None,
    };

    let version = ci_tag
        .or_else(git_describe)
        .unwrap_or_else(|| cargo_version.clone());

    // Catch a release tagged without bumping Cargo.toml (or vice versa).
    if let Some(tag) = version.strip_prefix('v') {
        let tag_version = tag.split('-').next().unwrap_or(tag);
        if tag_version != cargo_version {
            println!(
                "cargo:warning=git tag {version} does not match Cargo.toml version {cargo_version}"
            );
        }
    }

    println!("cargo:rustc-env=RTLTCP_VERSION={version}");
}

fn git_describe() -> Option<String> {
    let git = |args: &[&str]| -> Option<String> {
        let out = Command::new("git").args(args).output().ok()?;
        out.status
            .success()
            .then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
    };

    // Rebuild the version when HEAD moves or tags change.
    if let Some(git_dir) = git(&["rev-parse", "--git-dir"]) {
        println!("cargo:rerun-if-changed={git_dir}/HEAD");
        println!("cargo:rerun-if-changed={git_dir}/refs/tags");
        println!("cargo:rerun-if-changed={git_dir}/packed-refs");
        if let Some(head_ref) = git(&["symbolic-ref", "-q", "HEAD"]) {
            println!("cargo:rerun-if-changed={git_dir}/{head_ref}");
        }
    }

    git(&["describe", "--tags", "--match", "v[0-9]*"]).filter(|v| !v.is_empty())
}
