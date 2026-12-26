use std::process;

use uv_sbom::cli::entrypoint::run_cli;
use uv_sbom::shared::error::ExitCode;

#[tokio::main]
async fn main() {
    let exit_code: ExitCode = run_cli().await;
    process::exit(exit_code.as_i32());
}
