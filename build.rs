fn main() {
    // Link librtlsdr (>= 0.6.0, for rtlsdr_set_bias_tee). See src/device.rs.
    pkg_config::Config::new()
        .atleast_version("0.6.0")
        .probe("librtlsdr")
        .expect("librtlsdr >= 0.6.0 not found via pkg-config (install librtlsdr-dev)");
}
