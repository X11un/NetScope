//! Compiles the eBPF program, with the headers of the vendored libbpf.

use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo::rerun-if-changed=bpf/filter.bpf.c");
    let output = PathBuf::from(std::env::var_os("OUT_DIR").expect("set by cargo"));
    let include = std::env::var_os("DEP_BPF_INCLUDE").expect("set by libbpf-sys");
    let status = Command::new("clang")
        // -g: libbpf needs the BTF of the maps.
        .args(["-g", "-O2", "-target", "bpf", "-Wall", "-Wextra", "-Werror", "-isystem"])
        .arg(include)
        .args(["-c", "bpf/filter.bpf.c", "-o"])
        .arg(output.join("filter.bpf.o"))
        .status()
        .expect("clang is needed to compile the eBPF program");
    assert!(status.success(), "clang could not compile bpf/filter.bpf.c");
}
