# zkDTVM Patch Support

This `no_std` crate provides guest syscall bindings, framed oracle I/O, and optional ECDSA curve adapters for zkDTVM cryptography patches. On the zkDTVM RISC-V target, it emits inline ecalls and reads owned frames through the guest entrypoint's `read_vec_raw` symbol.

Enable the `ecdsa` feature for the secp256k1 and secp256r1 adapters. The raw syscall functions document the caller's alignment, buffer, and aliasing requirements. Applications can use the patched cryptography crates directly.

Run the host ABI layout tests with `cargo test --release`.
