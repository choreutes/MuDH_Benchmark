# Changelog

## v1.1.0

### Added
- **`packages.<system>.default` output in `flake.nix`**:
Enables `nix build .`/`nix run .` to compile/run the project directly, without entering the development shell.
- **`group` crate dependency (enables the `group` feature of `curve25519-dalek`)**: Exposes the `double` method (and others) of `curve25519-dalek` that is otherwise crate-private (`pub(crate)`).
This method is slightly more efficient than manual doubling by addition, since doubling a point has more structure than general point addition.
- **Correctness checks**: Every timed benchmark run now also verifies correctness. Bob's side of pqXDH, pqMuDH, and pqMuDH (w/ prep.) is independently computed from his own parameters and compared against Alice's, panicking immediately on disagreement.
- **`--raw-csv`/`-r` flag**: Disables all statistics functions and directly prints all benchmark results in CSV format instead. Replaces the former script-oriented behavior of `--count 1` (see Removed and Fixed), which is now treated like any other count.

### Changed
- The human-readable output now shows a short parameter summary (`count`, `kyber`, `opkb`) followed by a results table (`Protocol`, `Mean (µs)`, `Std Dev (µs)`), instead of one descriptive sentence per protocol. The baseline libsignal session-setup measurement is now reported separately below the table rather than as a fourth table row.

### Removed
- **`--verbose` flag**: This only ever affected the `--count 1` case, toggling between a descriptive sentence and bare numbers for use in scripts. With `--raw-csv` covering the script-oriented use case and `--count 1` being handled by the normal human-readable code path, there is nothing left for it to toggle.

### Fixed
- `pqmudh_alice` and `pqmudh_alice_with_prep`:
the double-and-add exponentiation loops used exclusive ranges `0..31`/`0..7` over 32-bit/8-bit quantities, silently discarding each exponent's least significant bit.
Loop bounds corrected to `0..32`/`0..8`, and the point doubling moved to the start of each inner-loop iteration via `group::Group::double`, replacing the previous `shared_point += shared_point` at the end of the loop.
- `pqmudh_alice` and `pqmudh_alice_with_prep` use Alice's raw private key material directly, silently assuming it corresponds to the positive-sign Edwards point Bob will later reconstruct from her Montgomery public key — a property key generation did not guarantee.
`setup_parameters` now regenerates both Alice's and Bob's relevant keys until this holds.
- `--count 1` runs now honor `--opkb`/`--kyber`, the same as `--count` values above 1 already did.
Previously both flags were silently ignored for a single run.
- The main loop ran `1..args.count`, i.e. only `count - 1` times, while still dividing the computed mean and standard deviation by the full `count`, silently under-sampling and under-reporting every multi-run invocation.
This has been corrected to `0..args.count` resulting in the correct number of loop iterations.
(Note: This bug affected all protocols in the same way, so their relative run times should not be affected.)
- `.gitignore` also now ignores `bin/` and Nix's `result`/`result-*` build-output symlinks.
