fn main() {
    // RustEmbed lit ces fichiers à la compilation. Cargo doit reconstruire le
    // binaire lorsque le frontend change, même si aucun fichier Rust n'a bougé.
    if std::env::var_os("CARGO_FEATURE_EMBED_UI").is_some() {
        println!("cargo:rerun-if-changed=../../frontend/build");
    }
}
