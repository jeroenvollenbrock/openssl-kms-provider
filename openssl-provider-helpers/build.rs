use std::env;
use std::path::PathBuf;

fn main() {
    // Try to get OpenSSL via pkg-config first
    let openssl_result = pkg_config::Config::new().atleast_version("3.0.0").probe("libcrypto");

    let (include_paths, link_paths, libs) = match openssl_result {
        Ok(lib) => (lib.include_paths.clone(), lib.link_paths.clone(), lib.libs.clone()),
        Err(e) => {
            // If pkg-config fails, check for environment variables
            if let Ok(openssl_dir) = env::var("OPENSSL_DIR") {
                println!("cargo:warning=pkg-config failed ({}), using OPENSSL_DIR={}", e, openssl_dir);
                println!("cargo:rerun-if-env-changed=OPENSSL_DIR");
                println!("cargo:rerun-if-env-changed=OPENSSL_LIB_DIR");
                println!("cargo:rerun-if-env-changed=OPENSSL_INCLUDE_DIR");

                let include_dir = env::var("OPENSSL_INCLUDE_DIR").unwrap_or_else(|_| format!("{}/include", openssl_dir));
                let lib_dir = env::var("OPENSSL_LIB_DIR").unwrap_or_else(|_| format!("{}/lib", openssl_dir));

                (
                    vec![PathBuf::from(&include_dir)],
                    vec![PathBuf::from(&lib_dir)],
                    vec!["crypto".to_string()],
                )
            } else {
                panic!("OpenSSL 3.0+ is required: {}", e);
            }
        }
    };

    // Build the C library
    let mut build = cc::Build::new();

    build.file("src/rsa.c").file("src/signature.c").include("include").flag("-fPIC");

    // Add OpenSSL include paths
    for include_path in &include_paths {
        build.include(include_path);
    }

    // Compile with appropriate flags
    build.compile("provider_helpers");

    // Tell cargo to look for the library
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    println!("cargo:rustc-link-search=native={}", out_dir.display());
    println!("cargo:rustc-link-lib=static=provider_helpers");

    // Link against OpenSSL
    for link_path in &link_paths {
        println!("cargo:rustc-link-search=native={}", link_path.display());
    }
    for lib in &libs {
        println!("cargo:rustc-link-lib={}", lib);
    }

    // Rerun if any source files change
    println!("cargo:rerun-if-changed=src/rsa.c");
    println!("cargo:rerun-if-changed=src/signature.c");
    println!("cargo:rerun-if-changed=include/provider-helpers.h");
}
