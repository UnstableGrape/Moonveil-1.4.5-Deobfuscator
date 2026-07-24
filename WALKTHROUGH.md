# How the MoonVeil decompiler works

## 1. Recognize the wrapper

`moonveil analyze` checks the version banner and signatures for Base64 decoding, sliding-window decompression, ChaCha-family decryption, SHA-256 key processing, the prototype deserializer, and the custom VM constructor. Instrumentation is allowed only when the expected v1.4.5 boundaries occur exactly once.

## 2. Recover serialized prototypes

MoonVeil's two small bootstrap programs are allowed to decode, but the protected third program is intercepted before normal execution. A binary-safe protocol serializes every table, key, value, and relationship. Python reconstructs that graph and identifies prototype metadata, instruction arrays, and nested prototypes.

## 3. Normalize lazy instructions

MoonVeil instructions can rewrite themselves when first reached. Following only normal runtime control flow would miss inactive callbacks and untaken branches. The exhaustive harness therefore registers every nested prototype and forces every program counter through the dispatcher repeatedly until its opcode stabilizes.

The harness supplies only proxy registers, proxy closure cells, a restricted standard library, and bounded task scheduling. This reveals register effects and decoded strings without granting Roblox APIs.

## 4. Decode semantics

The current v1.4.5 map covers all 39 stable IDs used by the supplied program. Examples include:

```text
GETIMPORT      R1, task.spawn
LOADK          R3, "Players"
NAMECALL       R4, R3, "WaitForChild"
CALL           R4, 2 arguments, 1 result
NEWCLOSURE     R2, child prototype
CAPTURE        by value/reference/upvalue
JUMPIFNOT      R1, target
FORGPREP       iterator registers, loop target
FORGLOOP       iterator registers, 2 variables
RETURN
```

Packed operands are decoded only after measurement against the VM. For example, the tested call format uses XOR transformations for its base, argument-count, and result-count fields. Unknown opcodes stop the command instead of being approximated.

## 5. Emit runnable Luau

Each recovered prototype becomes a factory that accepts explicit closure cells and returns a Luau function. Registers are stored in a simple frame. Reference captures share cells, value captures copy a value, and close-upvalue operations detach future register writes correctly.

Straight-line operations are grouped into basic blocks. Branches retain explicit targets, which is less pretty than guessed source but preserves semantics and is much smaller than the original flattened VM dispatcher.

## 6. Validate

The emitted file is parsed and compiled with `luau-compile`. The verifier then runs:

```text
original MoonVeil VM -> proxy-only environment -> observable event trace
recovered Luau      -> same environment       -> observable event trace
```

Allocation addresses and VM-internal decode records are removed. Every remaining event must match in order. For the supplied sample, both traces contain the same 536 events.

## Using it on another file

```powershell
python -m moonveil decompile "C:\path\obfuscated.lua" `
  -o "C:\path\recovered.luau" `
  --artifacts "C:\path\moonveil-artifacts"
```

If the command reports an unsupported wrapper or opcode, keep the artifacts and do not execute a partially guessed output. A different MoonVeil release may require a new wrapper profile or opcode calibration.

## GUI

```powershell
python -m moonveil.gui
```

The GUI invokes the same CLI pipeline in a background thread. Behavior verification is enabled by default.