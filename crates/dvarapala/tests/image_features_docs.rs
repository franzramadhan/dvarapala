//! Issue 383: the container image is built with every feature, so the
//! reference must not say that no published image has `http3` or `xdp`.

#[test]
fn config_reference_does_not_deny_image_features() {
    let path = format!("{}/../../CONFIG.md", env!("CARGO_MANIFEST_DIR"));
    let config = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    let flat = config.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(
        !flat.contains("no published binary or image has it"),
        "CONFIG.md says no published image has http3 or xdp"
    );
}
