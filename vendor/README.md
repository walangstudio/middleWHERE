# vendor

`russh/` is russh 0.65.4 from crates.io (upstream commit 4977b1a), unchanged in the commit that added it. Our change is the next commit on top: `git log -- vendor/russh`.

Why: russh refills a channel's window when data arrives, not when it is read, so one client that reads slowly stops every tunnel on the same bastion. The change adds a direct-tcpip stream that grants the window as its reader consumes.

Kept as a path patch, not a git one: cargo audit checks a path patch against the advisory database and skips a git one.

To update: replace `russh/` with the new crates.io source in one commit, then apply our change again and run the tests. Drop it all once upstream has the fix.
