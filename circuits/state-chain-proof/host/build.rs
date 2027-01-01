use zkm_build::build_program;

fn main() {
    println!("cargo:rerun-if-env-changed=BITCOIN_NETWORK");
    build_program("../guest");
}
