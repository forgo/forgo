# Architecture

This repository holds public building blocks, and the products made from
them. This file is the map of the whole and the rules every project keeps.
The Rust workspace has its own: [rust/ARCHITECTURE.md](rust/ARCHITECTURE.md).

## Layout

```text
forgo/
├── .github/     # every project's workflows, and the actions they share
├── rust/        # utilities: the Rust workspace, with the forgo CLI
├── products/    # applications built on the utilities
│   └── auth/    # forgo-auth: an OAuth 2.0 and login server, in C
└── sites/       # the libraries' public sites
```

One directory for each project, and no language owns the root.

## Utilities and products

| | `rust/` utilities | `products/*` |
|---|---|---|
| Purpose | One concern each, usable alone | Solve a user's problem by composing utilities |
| Dependencies | Lower layers only; third-party crates only from the [allow-list](.github/allowed-dependencies.txt) | Any utility; third-party only from the product's own allow-list |
| Bar | Conformance, benchmarks, every public item documented | End-to-end and security tests; budgets for size, memory and startup |
| Build | The one Cargo workspace | Its own native build and lockfile |
| Release | `<crate>@<version>` | `<product>@<version>` |

## Rules

1. **Dependencies point one way:** products use utilities. A utility never
   uses a product, and a product never uses another product.
2. **Extract on the second use.** Code becomes a utility when it exists
   twice, or when the next project needs it now, with measurements before
   and after. Then the copies are deleted.
3. **Each project works alone.** Go into its directory and use its native
   commands. There is no build tool for the whole repository.
4. **Connections are contracts:** the CLI's plugin protocol, an HTTP API, a
   pinned release.
5. **Private projects are ordinary users.** They live in their own
   repositories and depend on released versions only.
