//! The `truvia` binary. Everything lives in the `truvia_server` library (see its docs for
//! the subcommands and the process contract).

fn main() -> std::process::ExitCode {
    truvia_server::run()
}
