---
paths:
  - "**/*.rs"
---

# Rust Imports

One absolute way to name every item.

- **Within a crate**: absolute `crate::` paths in `use` and `pub use`.
- **Never `super::`** or bare relative module paths. The one exception is `use super::*;` as the first line of a colocated `#[cfg(test)] mod tests`. `scripts/lint-rust-imports.sh` (part of `make check`) enforces the `super::` part.
- **Cross-crate**: the crate name (`use palladium_native::System;`), declared in the crate's `Cargo.toml` as `palladium-native = { workspace = true }`.
- **Barrels**: re-export each crate's public API from `lib.rs`, and each module's from its `mod.rs`. Import from the crate root when a re-export exists.
- **No glob imports** (`use some::module::*;`) outside test modules.
- **Grouping**: `std`, then external and workspace crates, then `crate::`, with one blank line between groups. rustfmt sorts within each group.

```rust
// BAD
use super::literal::quoted;

// GOOD
use crate::rule::literal::quoted;
```

New crates: add the path to `[workspace.dependencies]` in the root `Cargo.toml` and depend on it with `{ workspace = true }`.
