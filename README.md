# Rust Manager

Blazing-fast, ultra-lightweight **MT-inspired Dual-Pane File & APK Manager** built with a **pure-Rust core** (`librust_manager_core.so`) and a **minimal Kotlin UI shell**.

## Zero Heavy Java Engines
- **Removed completely:** `REAndroid`, `JADX`, `dexlib2`, `baksmali`, `smali`, `apksig`, `dex2jar`, `arsc-parser.jar`, `bin-zip.jar`, `JCommand.jar`, `zip4j`, `commons-compress`, `lspatch-patcher.jar`, `sshd`, `smbj`, `jsch`, `ftpserver`.
- **100% Pure Rust (`rust-core/` — 31 JNI exports, `opt-level = 3`, LTO, 16 KB page aligned):**
  - Dual-pane fast folder size (`dirSize`) & recursive SIMD `memchr2` search (`searchDir`, `searchArchive`, `searchFile`)
  - Split-APK AntiSplit merger with **pure-Rust binary `resources.arsc` merge** + **in-place `AndroidManifest.xml` split-flag sanitizer** + **16 KB `.so` alignment**
  - Vendored zero-dependency MIT **`rv-tools`**: DEX parser, Smali disassembler + assembler, Java decompiler, AXML decode/encode, ARSC read/write/replace, APK V1/V2/V3 signer & verifier, APK builder
  - ELF inspector & **16 KB PT_LOAD alignment audit**
  - **Multi-Engine 1-click dumper** (Unity IL2CPP/Mono, Godot, Unreal, Flutter, Hermes, Cocos)
  - Single-pass mmap hashing (`MD5`, `SHA-1`, `SHA-256`, `SHA-512`, `CRC32`), duplicate finder, and fast file diff
- **5 Built-in Themes:** `Dark` | `Grey` | `Black` | `Light` | `Yellow` (pre-tinted recreate, zero black flash)

## Build (Codespaces / Linux)
```bash
chmod +x build.sh
./build.sh
```
Output: `app/build/outputs/apk/release/app-release.apk`
