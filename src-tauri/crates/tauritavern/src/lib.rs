mod app;
mod infrastructure;
mod observability_targets;
#[cfg(feature = "perf")]
pub mod perf;
mod platform;
mod presentation;
mod product;

// Tauri links its manifest only into binaries. The lib test executable also
// imports TaskDialogIndirect, which requires Common Controls v6 at startup.
#[cfg(all(test, windows))]
#[link(name = "resource", kind = "static")]
unsafe extern "C" {}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    app::host::run();
}
