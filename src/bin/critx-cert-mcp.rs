fn main() {
    let arguments: Vec<_> = std::env::args_os().skip(1).collect();
    std::process::exit(i32::from(critx_cert::mcp::run_stdio(&arguments)));
}
