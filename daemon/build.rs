use std::env;

fn main() {
    let mut builder = libbpf_cargo::SkeletonBuilder::new();
    builder.source("./src/bpf/kernel.bpf.c");
    let mut args = Vec::new();
    if let Ok(_) = env::var("CARGO_FEATURE_LOGGING") {
        args.push("-DLOGGING");
    }
    if let Ok(_) = env::var("CARGO_FEATURE_KILLSWITCH") {
        args.push("-DKILLSWITCH");
    }
    if let Ok(_) = env::var("CARGO_FEATURE_PROC_RULE_DELAYED") {
        args.push("-DPROC_RULE_DELAYED");
    }
    builder.clang_args(args.join(" "));
    builder.build_and_generate("./src/bpf.rs").unwrap()
}
