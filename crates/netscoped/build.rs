//! Compiles the eBPF programs, with the headers of the vendored libbpf.

use std::path::PathBuf;
use std::process::Command;

fn main() {
    let output = PathBuf::from(std::env::var_os("OUT_DIR").expect("set by cargo"));
    let include = std::env::var_os("DEP_BPF_INCLUDE").expect("set by libbpf-sys");
    println!("cargo::rerun-if-changed=bpf/process.bpf.h");
    for name in ["traffic", "programs", "deny", "capture", "names", "ports"] {
        let source = format!("bpf/{name}.bpf.c");
        println!("cargo::rerun-if-changed={source}");
        let status = Command::new("clang")
            // -g: libbpf needs the BTF of the maps.
            .args(["-g", "-O2", "-target", "bpf", "-D__TARGET_ARCH_x86"])
            .args(["-Wall", "-Wextra", "-Werror"])
            // BPF_PROG() declares every argument, and the header every function.
            .args(["-Wno-unused-parameter", "-Wno-unused-function", "-isystem"])
            .arg(&include)
            .args(["-c", &source, "-o"])
            .arg(output.join(format!("{name}.bpf.o")))
            .status()
            .expect("clang is needed to compile the eBPF programs");
        assert!(status.success(), "clang could not compile {source}");
    }
}
