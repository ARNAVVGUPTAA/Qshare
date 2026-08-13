fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Compile Nearby Connections / Quick Share protocol buffer definitions.
    // Generated code is placed in OUT_DIR and included via `include!` in lib.rs.
    prost_build::compile_protos(
        &[
            "proto/nearby.proto", 
            "proto/ukey.proto", 
            "proto/securemessage.proto",
            "proto/device_to_device_messages.proto",
            "proto/securegcm.proto",
            "proto/wire_format.proto",
        ], 
        &["proto/"]
    )?;

    // Re-run if proto definitions change.
    println!("cargo::rerun-if-changed=proto/nearby.proto");
    println!("cargo::rerun-if-changed=proto/ukey.proto");
    println!("cargo::rerun-if-changed=proto/securemessage.proto");

    Ok(())
}
