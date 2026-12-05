`flake/` holds `flake.nix` and `flake.lock` byte-identical to
`examples/nix-darwin-spike` at commit `1e87b18e54e23a834fa07aeeda76abe9c67a4698`
(branch `spike/nix-darwin-target`, never merged); `flake.lock` digests to
`f59d8c849c55fd62b39f91c7300f0e20f7cd6140825c9fa19bb399cb57c2ca3e`.
The tests build their evaluation records in code from the facts the spike
recorded. They are hand-written, not captured `nix eval` output, and use a
synthetic store path.
