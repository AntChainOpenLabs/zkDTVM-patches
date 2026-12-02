# zkDTVM guest cryptography patches

Select the tag for each crate in the guest workspace. The elliptic-curve and hash families use separate tags so Cargo resolves the intended implementation for each package and version.

```toml
[patch.crates-io]
substrate-bn = { git = "https://github.com/AntChainOpenLabs/zkDTVM-patches", tag = "v1.0.0-alpha" }
ecdsa = { git = "https://github.com/AntChainOpenLabs/zkDTVM-patches", tag = "v1.0.0-alpha" }
k256 = { git = "https://github.com/AntChainOpenLabs/zkDTVM-patches", tag = "patch-k256-0.13.4-zkdtvm-1.0.0-alpha" }
p256 = { git = "https://github.com/AntChainOpenLabs/zkDTVM-patches", tag = "patch-p256-0.13.2-zkdtvm-1.0.0-alpha" }
sha3 = { git = "https://github.com/AntChainOpenLabs/zkDTVM-patches", tag = "patch-sha3-0.10.8-zkdtvm-1.0.0-alpha" }
```

| Package | Version | Release source | Upstream base |
| --- | --- | --- | --- |
| `zkdtvm-patch-support` | 0.1.0 | [`v1.0.0-alpha`](https://github.com/AntChainOpenLabs/zkDTVM-patches/tree/v1.0.0-alpha/zkdtvm-patch-support) | zkDTVM |
| `substrate-bn` | 0.6.0 | [`v1.0.0-alpha`](https://github.com/AntChainOpenLabs/zkDTVM-patches/tree/v1.0.0-alpha/bn) | [sp1-patches/bn at `e0d67f219`](https://github.com/sp1-patches/bn/commit/e0d67f219b2ad6a1887e3275b7ba09ada4b1afb6) |
| `ecdsa` | 0.16.9 | [`v1.0.0-alpha`](https://github.com/AntChainOpenLabs/zkDTVM-patches/tree/v1.0.0-alpha/signatures/ecdsa) | [sp1-patches/signatures at `1880299a4`](https://github.com/sp1-patches/signatures/commit/1880299a48fe7ef249edaa616fd411239fb5daf1) |
| `k256` | 0.13.4 | [`patch-k256-0.13.4-zkdtvm-1.0.0-alpha`](https://github.com/AntChainOpenLabs/zkDTVM-patches/tree/patch-k256-0.13.4-zkdtvm-1.0.0-alpha/k256/k256) | [sp1-patches/elliptic-curves at `f7d8998e0`](https://github.com/sp1-patches/elliptic-curves/commit/f7d8998e05d8cbcbd8e543eba1030a7385011fa8) |
| `p256` | 0.13.2 | [`patch-p256-0.13.2-zkdtvm-1.0.0-alpha`](https://github.com/AntChainOpenLabs/zkDTVM-patches/tree/patch-p256-0.13.2-zkdtvm-1.0.0-alpha/p256/p256) | [sp1-patches/elliptic-curves at `10cca2ef9`](https://github.com/sp1-patches/elliptic-curves/commit/10cca2ef98bebbad35e2475849433fc3e75e27d9) |
| `sha3` | 0.10.8 | [`patch-sha3-0.10.8-zkdtvm-1.0.0-alpha`](https://github.com/AntChainOpenLabs/zkDTVM-patches/tree/patch-sha3-0.10.8-zkdtvm-1.0.0-alpha/sha3/sha3) | [sp1-patches/RustCrypto-hashes at `8f6d303c0`](https://github.com/sp1-patches/RustCrypto-hashes/commit/8f6d303c0861ba7e5adcc36207c0f41fe5edaabc) |
| `curve25519-dalek` | 4.1.3 | [`v1.0.0-alpha`](https://github.com/AntChainOpenLabs/zkDTVM-patches/tree/v1.0.0-alpha/curve25519-dalek/curve25519-dalek) | [dalek-cryptography/curve25519-dalek at `5312a0311`](https://github.com/dalek-cryptography/curve25519-dalek/commit/5312a0311ec40df95be953eacfa8a11b9a34bc54) |
| `curve25519-dalek-ng` | 4.1.1 | [`v1.0.0-alpha`](https://github.com/AntChainOpenLabs/zkDTVM-patches/tree/v1.0.0-alpha/curve25519-dalek-ng) | [zkcrypto/curve25519-dalek-ng at `763a0faaf`](https://github.com/zkcrypto/curve25519-dalek-ng/commit/763a0faaf54752b06702b39e2296173ab76c2204) |
| `ed25519-consensus` | 2.1.0 | [`v1.0.0-alpha`](https://github.com/AntChainOpenLabs/zkDTVM-patches/tree/v1.0.0-alpha/ed25519-consensus) | [penumbra-zone/ed25519-consensus at `78f83b217`](https://github.com/penumbra-zone/ed25519-consensus/commit/78f83b21767077f602f30148e513a52e844abbb6) |
| `sha2` | 0.10.8 | [`patch-sha2-0.10.8-zkdtvm-1.0.0-alpha`](https://github.com/AntChainOpenLabs/zkDTVM-patches/tree/patch-sha2-0.10.8-zkdtvm-1.0.0-alpha/rustcrypto-hashes-0.10.8/sha2) | [RustCrypto/hashes at `28a7b0da9`](https://github.com/RustCrypto/hashes/commit/28a7b0da94a581e71e85d264836e1c3f8343338e) |
| `sha2` | 0.9.8 | [`patch-sha2-0.9.8-zkdtvm-1.0.0-alpha`](https://github.com/AntChainOpenLabs/zkDTVM-patches/tree/patch-sha2-0.9.8-zkdtvm-1.0.0-alpha/rustcrypto-hashes-0.9.8/sha2) | [RustCrypto/hashes at `a7431da03`](https://github.com/RustCrypto/hashes/commit/a7431da030b14ff144a30638c7cd3604befc1512) |

The SHA-2 tags preserve the upstream release snapshots. Both use the upstream SHA-2 implementation.

Each upstream component retains its own license and copyright notices. The support crate provides the zkDTVM guest syscall bindings used by the curve patches.
