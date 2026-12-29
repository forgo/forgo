# forgo

**Small, exact building blocks for software, and what gets built from them.** Rust libraries, a login server and web components that do one job well, need little or nothing else, and show their measurements.

| | What it is | Made with |
|---|---|---|
| **[Rust libraries](rust)** | YAML, TOML, JSON, Markdown, PNG, compression, regular expressions, syntax highlighting and a code editor's core | Rust, no required third-party dependencies, no `unsafe` |
| **[forgo-auth](products/auth)** | A login server: OAuth 2.0, users, two-factor sign-in and an admin console in one 4 MB program | C11 and libsodium |
| **[forgo-ui](https://github.com/forgo/forgo-ui)** | More than 50 accessible web components that take on your look | Plain JavaScript, no dependencies, no build |

> [!NOTE]
> This is young. forgo-ui has release candidates; the rest runs from source, and names can still change.

## Try something

<details open>
<summary><strong>Color some code in your terminal</strong>, as VS Code would</summary>

You need [Rust](https://rustup.rs).

```bash
cargo install --git https://github.com/forgo/forgo forgo_cli
forgo highlight src/main.rs
```

`forgo highlight --list` names the languages and themes. `--format html` writes HTML instead.

</details>

<details>
<summary><strong>Run your own login server</strong></summary>

You need a C compiler, `make`, `curl` and libsodium (`brew install libsodium`, or `apt install libsodium-dev`).

```bash
git clone https://github.com/forgo/forgo
cd forgo/products/auth
make
./build/bin/forgo-auth-server --dev
```

Open http://localhost:8080/admin/ and sign in with `dev-token`. Nothing is kept when it stops.

</details>

<details>
<summary><strong>Edit YAML from Rust</strong>, and keep its comments</summary>

```bash
cargo add forgo_lib_yaml --git https://github.com/forgo/forgo
```

```rust
use forgo_lib_yaml::Document;

fn main() -> Result<(), forgo_lib_yaml::Error> {
    let mut doc = Document::parse("image: app:1.0   # pinned by CD\n")?;
    doc.set("image", "app:1.1")?;
    assert_eq!(doc.to_string(), "image: app:1.1   # pinned by CD\n");
    Ok(())
}
```

</details>

<details>
<summary><strong>Put a button on a web page</strong></summary>

Save this as `hello.html` and open it:

```html
<!doctype html>
<link rel="stylesheet" href="https://cdn.jsdelivr.net/gh/forgo/forgo-ui@v0.4.0-rc.4/theme/default-theme.css">
<script type="module" src="https://cdn.jsdelivr.net/gh/forgo/forgo-ui@v0.4.0-rc.4/src/index.js"></script>

<forgo-button variant="solid" intent="accent">Save</forgo-button>
```

</details>

## Does it hold up?

The libraries run against their formats' official tests, and are measured beside the best alternatives. The results are kept with the code, including where others win.

| | Checked against | Measured |
|---|---|---|
| [YAML](rust/crates/forgo_lib_yaml) | all 402 cases of the official test suite | the fastest Rust loader measured on five of six inputs |
| [TOML](rust/crates/forgo_lib_toml) | every case of toml-test, for 1.0 and 1.1 | nearly 4× as fast as `toml` on a large lockfile |
| [Markdown](rust/crates/forgo_lib_markdown) | every CommonMark and GitHub example, byte for byte | 9–34% faster than `pulldown-cmark` on real documents |
| [Highlighting](rust/crates/forgo_lib_syntax_highlight) | VS Code's own tests: every token and color | a first screen in 0.18–1.1 ms; tree-sitter takes 6–18 ms |
| [forgo-ui](https://github.com/forgo/forgo-ui) | about 3,400 tests with real keys and mouse, in Chrome and Firefox | about 40 KB, compressed, for a page with a button |

[rust/README.md](rust/README.md) has every library, and what each was checked against.

## How it's made

- **Few dependencies, each chosen.** The Rust build fails if one appears that isn't on [the list](.github/allowed-dependencies.txt).
- **Ciphers come from experts.** They are libsodium's and RustCrypto's, never our own.
- **Everything works alone.** Take one library, or one component, and leave the rest.
- **Claims come with a test or a number.**

## Find your way

```text
rust/            the libraries and the command line tool
products/auth/   the login server
sites/           the libraries' public websites
```

Each folder has its own README and builds with its own language's tools. [ARCHITECTURE.md](ARCHITECTURE.md) has the map and the rules.

Found a bug? [Open an issue](https://github.com/forgo/forgo/issues). Found a security problem? Please [report it privately](SECURITY.md).

## License

[MIT](LICENSE)
