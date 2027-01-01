fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    // The icon of the program and its window: GPUI takes the one with the number 1.
    #[cfg(windows)]
    {
        println!("cargo:rerun-if-changed=rever.rc");
        embed_resource::compile("rever.rc", embed_resource::NONE)
            .manifest_optional()
            .expect("no icon for the program");
    }
}
