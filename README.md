# solflare-recover

***Solflare-recover*** is a high-performance password recovery tool for legacy Solflare Solana keystore files. Built in Rust with multi-threading for optimal cracking speed (~2,500 passwords per second on 8 threads).

The tool **a)** reads candidate passwords from a file or STDIN, **b)** derives the key, **c)** decrypts the keystore, and **d)** verifies the resulting address against the one recorded in the file. When found, the password is printed to the console and both password and private key are written to `pot.txt` for import into another wallet software for Solana.

This tool is offered free of charge by Niels from [Wallet Recovery NL](https://walletrecovery.nl/). If you need professional assistance in recovering your wallet, you can contact me.

<img width="1905" height="394" alt="solflare-recover-solana" src="https://github.com/user-attachments/assets/44d48410-5318-4b9a-b745-6f3804f3e508" />


## Requirements

- **Binary users:** No additional dependencies — download the Linux binary or Windows executable.
- **Source builders:** Rust (stable, 2021 edition) and OpenSSL development headers.

## Build from Source

Prebuilt binaries require no dependencies. Building from source requires Rust and, on Windows, Perl.

<details>
<summary><b>Linux</b></summary>

<br>

- Install Rust and Cargo: <https://www.rust-lang.org/tools/install>
- Install OpenSSL development headers and `pkg-config`:

  ```bash
  # Debian / Ubuntu / Mint
  sudo apt install -y build-essential pkg-config libssl-dev

  # Fedora / RHEL
  sudo dnf install -y gcc pkgconf-pkg-config openssl-devel

  # Arch / Manjaro
  sudo pacman -S --needed base-devel pkgconf openssl
  ```

- Set the `openssl` dependency in `Cargo.toml`:

  ```toml
  openssl = "0.10"
  ```

- Clone and build:

  ```bash
  git clone https://github.com/niels-wallet-recovery-nl/solflare-recover.git
  cd solflare-recover
  RUSTFLAGS="-C target-cpu=native" cargo build --release
  ```

- Binary: `target/release/solflare-recover`

</details>

<details>
<summary><b>Windows</b></summary>

<br>

- Install the Microsoft C++ Build Tools: <https://visualstudio.microsoft.com/visual-cpp-build-tools/> (select "Desktop development with C++")
- Install Rust and Cargo: <https://www.rust-lang.org/tools/install>
- Install Strawberry Perl: <https://strawberryperl.com/>
- Restart the computer
- Add Strawberry Perl to your user `PATH` if the installer did not:

  ```
  C:\Strawberry\perl\bin
  C:\Strawberry\c\bin
  ```

- Set the `openssl` dependency in `Cargo.toml`:

  ```toml
  openssl = { version = "0.10", features = ["vendored"] }
  ```

- Clone and build:

  ```powershell
  git clone https://github.com/niels-wallet-recovery-nl/solflare-recover.git
  cd solflare-recover
  $env:RUSTFLAGS="-C target-cpu=native"
  cargo build --release
  ```

- Binary: `target\release\solflare-recover.exe`

</details>

## Examples

Use `./solflare-recover` on Linux/macOS or `solflare-recover.exe` on Windows.

```bash
# Single password test
echo 'Solana123' | solflare-recover.exe -f solflare-keystore-5f8p1fPaY8pEt6XhW7CxYdensmDCZUPZ2HygUzb8gtDC_Solana123.json

# Run benchmark on Linux to test the speed by repeatedly printing some dummy text 100k times. On Windows use subsystems for linux.
time printf 'HelloWorld\n%.0s' {1..100000} | solflare-recover.exe -f solflare-keystore-5f8p1fPaY8pEt6XhW7CxYdensmDCZUPZ2HygUzb8gtDC_Solana123.json

# Multiple passwords with 8 threads
solflare-recover.exe -f keystore.json -p passwords.txt -w 8 

# Load from STDIN (e.g., hashcat output)
cat rockyou.txt | ./solflare-recover -f keystore.json -w 8

# Disable private key export
solflare-recover.exe -f keystore.json -p passwords.txt -w 8 -e false


```

## Options

| Flag | Description | Default |
|------|-------------|---------|
| `-f, --file <PATH>` | Keystore JSON | `solflare-keystore.json` |
| `-p, --password-file <PATH>` | Password list file | Optional (STDIN) |
| `-w, --workers <N>` | Worker threads | `1` |
| `-e, --export-private-key <BOOL>` | Write private key to pot.txt | `true` |
| `--target <ADDR>` | Override detected address | Auto-discovered |
| `--list-targets` | List all address-shaped strings | — |
| `--salt-mode <MODE>` | `raw` (Solflare) or `hex` (Web3) | `raw` |
| `--iv-hex <HEX>` | Manual IV override (32 hex chars) | Derived |
| `--mac-check` | Enable MAC validation | Off |
| `--dump` | Print key/plaintext per password | Off |
| `-d, --debug` | Print derived address per password | Off |
| `-V, --version` | Show version | — |
| `-h, --help` | Show help | — |

`--dump` and `--debug` force `-w 1` for readable output.
Press 'p' while running the `solflare-recover` to pause and attack. Pres 'p' again to resume the attack.

## Why This Tool Exists

Solflare keystores deviate from the Web3 Secret Storage convention:

1. **Wrong `cipher` field.** Keystores declare `"aes-128-ctr"` but PBKDF2 outputs 32 bytes. PyCryptodome selects AES variant from *key length*, making this effectively AES-256-CTR. Honoring the declaration produces garbage.

2. **Raw salt encoding.** The `salt` is a hex string but fed to PBKDF2 as raw ASCII bytes, not decoded. Result: 64 bytes, not 32.

3. **No explicit IV.** `cipherparams` contains a `counter` integer mapped to the 128-bit AES-CTR initial block as big-endian, right-aligned.

This tool handles all three Solflare-specific deviations. It was verified against a reference Python implementation and tested with wallets created on legacy.solflare.com.

## Performance

Tested with `c=8192`, SHA-512, release build with `target-cpu=native` on a 8 core laptop:

| Threads | Throughput |
|---------|------------|
| 1 | ~350 pw/s |
| 8 | ~2,500 pw/s |

Scaling is close to linear.

## Legal

Use only on keystores you own or are authorized to recover.

## License

Apache License 2.0.

## Buy Me a Beer

If this helped you recover a wallet, donations are appreciated.

| Chain | Address |
|-------|---------|
| Solana | `9DaPuWKExgtAamgo9gmXbyQXX2fvktPShHRWrYYvZVhQ` |
| Bitcoin | `bc1qma6ag4vye3qp3h97jddnautqfj6y8xf7ggh9pd` |
| Ethereum | `0x7C1e20d4c3bd294715Bad72cA82a6d1D28043CE0` |
```
