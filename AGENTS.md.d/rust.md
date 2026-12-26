# rust

consider IPv6 and listen on dual stack unless explicitly asked otherwise.
compose async I/O on the existing runtime. keep cancellation and shutdown local
to the owner. never bridge async I/O through a synchronous worker.

explain the reason for validation where it protects untrusted input, protocol
invariants or prevents silent damage. avoid checking values we generate ourselves.

in the application use pub and relative imports. start log messages and
comments in lowercase. avoid underscores in module names. use the service's
rustfmt.toml. preserve the wire libraries' existing formatting and conventions.
