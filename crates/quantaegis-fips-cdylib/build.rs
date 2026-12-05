//! Build script for `quantaegis-fips-cdylib`.
//!
//! On the target Linux `x86_64` LP64 GNU operating environment, enforces:
//! - Full RELRO + eager symbol binding (`-Wl,-z,relro -Wl,-z,now`)
//! - Non-executable stack (`-Wl,-z,noexecstack`)
//! - Process-lifetime residency (`-Wl,-z,nodelete`, `DF_1_NODELETE`), preventing `dlclose` from
//!   unmapping the process-wide FIPS singleton or bypassing terminal `ErrorState` lockout
//!
//! Deliberately does NOT pass a custom GNU `--version-script` so `rustc`'s own `cdylib` export
//! script remains authoritative and emits only the exact 26 `#[unsafe(no_mangle)] pub extern "C"`
//! symbols verified by `xtask fips-verify`.

use std::env;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    let target_ptr_width = env::var("CARGO_CFG_TARGET_POINTER_WIDTH").unwrap_or_default();

    if target_os == "linux"
        && target_arch == "x86_64"
        && target_env == "gnu"
        && target_ptr_width == "64"
    {
        // Eager binding eliminates lazy PLT resolution on post-fork rejection paths and satisfies
        // the `xtask fips-verify` BIND_NOW requirement.
        println!("cargo:rustc-cdylib-link-arg=-Wl,-z,now");
        println!("cargo:rustc-cdylib-link-arg=-Wl,-z,relro");
        println!("cargo:rustc-cdylib-link-arg=-Wl,-z,noexecstack");
        // Process-lifetime residency ensures `dlclose` cannot unload active SSPs or clear
        // irreversible `ErrorState` lockout.
        println!("cargo:rustc-cdylib-link-arg=-Wl,-z,nodelete");
    }
}
