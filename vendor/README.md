# vendor

`russh/` is russh 0.65.4 from crates.io (upstream commit 4977b1a), unchanged in the commit that added it but for `russh/rustfmt.toml`, which keeps `cargo fmt` off upstream code. Our changes are the commits on top: `git log -- vendor/russh`.

Why: russh refills a channel's window when data arrives, not when it is read, so one client that reads slowly stops every tunnel on the same bastion. The change adds a direct-tcpip stream that grants the window as its reader consumes.

Kept as a path patch, not a git one: cargo audit checks a path patch against the advisory database and skips a git one.

To update: replace `russh/` with the new crates.io source in one commit, keeping `rustfmt.toml`, then apply our changes again and run the tests (CI runs the library's own too). Drop it all once upstream has the fix.
