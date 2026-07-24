# MoonVeil v1.4.5 deobfuscator — automation bundle

## Quick start

- Double-click `Start GUI.bat` for the file-picker interface.
- Or drag an obfuscated `.lua`/`.luau` file onto `Decompile File.bat`.
- Run `Verify Installation.bat` to check the packaged components.

No installation step or Python package download is required. Python 3.10+ must be installed; the tested Luau runtime is bundled locally.


This project devirtualizes the tested MoonVeil Obfuscator v1.4.5 wrapper and emits runnable Luau. It decodes the encrypted payload, recovers every nested prototype, forces MoonVeil's lazy instruction decoders to stabilize, maps the recovered VM operations, rebuilds closures and control flow, and compiler-validates the result.

The output preserves VM behavior with generated register names. Original local-variable names, formatting, and comments were discarded by obfuscation and cannot be recovered exactly.

## Fastest use

From this folder:

```powershell
python -m moonveil decompile script.lua -o clean.luau --artifacts output
```

Expected result:

```text
decompiled 26 prototypes and 1301 instruction records into ...\clean.luau
sandbox verification matched 536 observable events
```

`clean.luau` is the runnable recovered program. The optional `--artifacts` directory contains the decoded VM graph, constants, instructions, protocol, and verification report.

To use the file-picker GUI:

```powershell
python -m moonveil.gui
```

Choose the obfuscated `.lua`/`.luau` file, choose an output file, and click **Decompile**.

## Requirements

- Python 3.10 or newer
- Official Luau CLI binaries (`luau` and preferably `luau-compile`)

The runtime is discovered in this order:

1. `--luau C:\path\to\luau.exe`
2. `LUAU_PATH`
3. `.tools\luau-0.722\luau.exe`
4. `luau`/`luau.exe` on `PATH`

This workspace already includes the tested Luau runtime under `.tools`.

## What the decompile command does

1. Confirms that the input matches the tested v1.4.5 wrapper layout.
2. Runs only MoonVeil's decode/bootstrap stages in official Luau CLI.
3. Dumps the serialized prototype graph before the protected program receives real APIs.
4. Discovers every nested prototype and normalizes every lazy instruction.
5. Decodes packed operands and lifts all opcode IDs present in the payload.
6. Rebuilds registers, calls, tables, branches, generic-for loops, closures, captures, and upvalues.
7. Groups straight-line instructions into semantic basic blocks.
8. Emits runnable Luau and validates it with `luau-compile` when available.
9. Executes both versions in the same proxy-only sandbox and compares deterministic observable events.

For the supplied sample, all 39 stable opcode IDs are supported and the recovered source matches all 536 observable sandbox events in order.

## Output and artifacts

With `--artifacts output`, the command writes:

- `clean.luau` (at the path passed to `-o`): runnable recovered Luau
- `prototype_graph.json`: lossless typed MoonVeil table graph
- `prototypes.json`: normalized static prototype tree
- `decoded_prototypes.json`: stable instructions, decoded strings, fields, and probe effects
- `constants.json`: recovered constants
- `moonveil.asm`: raw private-VM listing
- `moonveil.raw.asm`: complete graph rendering
- `decode_protocol.txt`: exhaustive decoder protocol
- `decompile_manifest.json`: input hash, runtime, opcode set, and verification result

## Other commands

```powershell
python -m moonveil analyze script.lua
python -m moonveil extract script.lua -o output\outer_payload.bin
python -m moonveil dump script.lua -o output
python -m moonveil instrument script.lua -o output\instrumented.luau
```

`dump` stops before semantic lifting and is useful when researching a different wrapper build.

## Accuracy and limits

The decompiler fails closed when it sees an unsupported wrapper layout or unmapped opcode. It does not invent source for unknown instructions.

The generated program is intentionally register-explicit where necessary. That makes closure references and branch behavior auditable and avoids unsafe guesses during source beautification. Straight-line instructions are already compacted into basic blocks, but the result will not reproduce original variable names.

Sandbox verification is strong regression evidence, not a proof over every possible Roblox state. It exercises globals, properties, calls, arguments, table configurations, callbacks, task spawns, and assignments without exposing Roblox, filesystem, or network APIs. Use `--no-verify` only when you explicitly want to skip that comparison.

This implementation targets the tested MoonVeil v1.4.5 wrapper layout. Other versions may use different field IDs, operand encodings, or dispatcher structure.

## Safety

Official Luau CLI does not provide Roblox services. The protected program is evaluated with proxy objects and blocked `loadstring`; it does not receive network or filesystem functions from this tool. Still, only inspect code you are authorized to analyze and use a disposable environment for unknown wrappers, because arbitrary statements could exist outside the protected MoonVeil payload.

## Tests

```powershell
python -m unittest discover -s tests -v
python -m moonveil decompile script.lua -o output\clean.luau --artifacts output\run
```