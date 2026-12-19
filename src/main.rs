#[cfg(not(feature = "cli"))]
mod output;

#[cfg(not(feature = "cli"))]
fn run() -> u8 {
    const BUILD: &str = "critx-cert needs --features cli (both programs: --features cli,mcp; server only: --no-default-features --features mcp; library only: --lib).";
    let mut args = std::env::args_os().skip(1);
    let flag = args.next();
    match (
        flag.as_deref().and_then(std::ffi::OsStr::to_str),
        args.next(),
    ) {
        (Some("--version" | "-V"), None) => output::deliver(
            "critx-cert",
            0,
            concat!("critx-cert ", env!("CARGO_PKG_VERSION"), "\n").as_bytes(),
        ),
        (Some("--help" | "-h"), None) => {
            output::deliver("critx-cert", 0, format!("{BUILD}\n").as_bytes())
        }
        _ => output::error("critx-cert", BUILD),
    }
}

fn main() -> std::process::ExitCode {
    #[cfg(not(feature = "cli"))]
    let status = run();
    #[cfg(feature = "cli")]
    let status = critx_cert::cli::run(std::env::args_os());
    status.into()
}
