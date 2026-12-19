// musl's malloc takes one process-wide lock per allocation and free: the static musl binary of the drop-in image spent
// most of its CPU under concurrent load waiting on it (perf-a). Other targets keep their platform allocator.
#[cfg(target_env = "musl")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

fn main() {
    // Before anything uses TLS: the process-level rustls provider.
    keyclaw::install_crypto_provider();
    let status = keyclaw::cli::launcher::kc_sh(std::env::args().skip(1).collect());
    keyclaw::cli::launcher::trace_phase("command-returned");
    // The async log handlers write what they still hold before the process ends.
    keyclaw::logging::flush();
    keyclaw::cli::launcher::trace_phase("logs-flushed");
    // The dev-file store's H2 database closed cleanly, as Agroal's pool closes it on shutdown.
    keyclaw::cli::launcher::trace_phase("store-closing");
    keyclaw::storage::h2::close();
    keyclaw::cli::launcher::trace_phase("store-closed");
    // A pipe's reader gets the output before the process ends (upstream's harness reads only while it lives).
    keyclaw::cli::launcher::await_output_read();
    keyclaw::cli::launcher::trace_phase("output-drained");
    // Last stamp before the exit call: a trace that ends here means the process hung in exit (atexit, thread teardown).
    keyclaw::cli::launcher::trace_phase("exiting");
    std::process::exit(status);
}
