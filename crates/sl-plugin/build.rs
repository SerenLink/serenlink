//! Puts the trust store the device starts from, and a development build's extra root
//! certificate, into the plugin. Both are files named by environment variables, so no key is in
//! the repository and a build knows one set of keys only.
use std::{env, fs, path::Path};

fn main() {
    let out = env::var("OUT_DIR").expect("cargo sets OUT_DIR");
    for (var, name) in [
        ("SL_PLUGIN_TRUST_STORE", "trust-store"),
        ("SL_PLUGIN_DEV_ROOT", "dev-root"),
    ] {
        println!("cargo::rerun-if-env-changed={var}");
        let bytes = match env::var(var) {
            Ok(path) => {
                println!("cargo::rerun-if-changed={path}");
                fs::read(&path).unwrap_or_else(|e| panic!("{var}: {path}: {e}"))
            }
            // A plugin without a trust store refuses to start and says so.
            Err(_) => Vec::new(),
        };
        fs::write(Path::new(&out).join(name), bytes).expect("OUT_DIR can be written");
    }
}
