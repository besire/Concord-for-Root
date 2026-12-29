//! Disposable test library. The constructor records a load even on dlclose
//! or failed ABI negotiation. No optional component is implemented here.

extern "C" fn record_load() {
    if let Some(file) = std::env::var_os("CFR_LOAD_MARKER") {
        let _ = std::fs::write(file, b"loaded\n");
    }
}

#[used]
#[unsafe(link_section = ".init_array")]
static ON_LOAD: extern "C" fn() = record_load;
