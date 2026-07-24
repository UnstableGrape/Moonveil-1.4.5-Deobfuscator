from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

from . import __version__
from .decoded import parse_decode_protocol
from .lifter import emit_luau
from .tracing import run_decode_all, verify_emitted_trace
from .core import (
    MoonVeilError,
    analyze,
    decode_payload,
    find_luau,
    graph_summary,
    instrument,
    normalize_prototypes,
    parse_dump,
    read_source,
    run_dump,
    vm_disassembly,
    write_json,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="moonveil",
        description=(
            "Extract MoonVeil v1.4.5 VM data without executing the protected program."
        ),
    )
    parser.add_argument("--version", action="version", version=__version__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    analyze_parser = subparsers.add_parser("analyze", help="identify wrapper layers")
    analyze_parser.add_argument("input", type=Path)
    analyze_parser.add_argument("--json", action="store_true")

    extract_parser = subparsers.add_parser(
        "extract", help="Base64-decode the outer serialized payload"
    )
    extract_parser.add_argument("input", type=Path)
    extract_parser.add_argument("-o", "--output", type=Path, required=True)

    instrument_parser = subparsers.add_parser(
        "instrument", help="write a VM-blocking, prototype-dumping Luau copy"
    )
    instrument_parser.add_argument("input", type=Path)
    instrument_parser.add_argument("-o", "--output", type=Path, required=True)

    dump_parser = subparsers.add_parser(
        "dump", help="decode and dump the MoonVeil prototype graph"
    )
    dump_parser.add_argument("input", type=Path)
    dump_parser.add_argument("-o", "--output-dir", type=Path, required=True)
    dump_parser.add_argument("--luau", type=Path)
    dump_parser.add_argument("--timeout", type=float, default=20.0)

    decompile_parser = subparsers.add_parser(
        "decompile",
        help="decode MoonVeil VM instructions and emit runnable Luau",
    )
    decompile_parser.add_argument("input", type=Path)
    decompile_parser.add_argument("-o", "--output", type=Path, required=True)
    decompile_parser.add_argument(
        "--artifacts",
        type=Path,
        help="optional directory for decoded graphs, instructions, and protocol",
    )
    decompile_parser.add_argument("--luau", type=Path)
    decompile_parser.add_argument("--timeout", type=float, default=30.0)
    decompile_parser.add_argument(
        "--no-verify",
        action="store_true",
        help="skip sandboxed original-versus-recovered behavior comparison",
    )

    import_parser = subparsers.add_parser(
        "import-protocol",
        help="convert a captured instrumented Luau dump into JSON/listing files",
    )
    import_parser.add_argument("input", type=Path)
    import_parser.add_argument("-o", "--output-dir", type=Path, required=True)

    return parser


def _print_analysis(result: object, as_json: bool) -> None:
    data = result.as_dict()  # type: ignore[attr-defined]
    if as_json:
        print(json.dumps(data, indent=2))
        return
    print(f"file:       {data['path']}")
    print(f"sha256:     {data['sha256']}")
    print(f"version:    {data['version'] or 'unknown'}")
    print(f"supported:  {'yes' if data['supported'] else 'no'}")
    print(f"payload:    {data['payload_bytes']} decoded bytes")
    print("layers:")
    for layer in data["layers"]:
        print(f"  - {layer}")
    for note in data["notes"]:
        print(f"note: {note}")


def _write_artifacts(graph: dict, output_dir: Path) -> dict:
    output_dir.mkdir(parents=True, exist_ok=True)
    write_json(output_dir / "prototype_graph.json", graph)
    (output_dir / "moonveil.raw.asm").write_text(
        graph_summary(graph), encoding="utf-8"
    )
    normalized = normalize_prototypes(graph)
    write_json(output_dir / "prototypes.json", normalized)
    write_json(output_dir / "constants.json", normalized["constants"])
    (output_dir / "moonveil.asm").write_text(
        vm_disassembly(normalized), encoding="utf-8"
    )
    return normalized


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        input_path: Path = args.input.resolve()
        if args.command == "analyze":
            _print_analysis(analyze(input_path), args.json)
        elif args.command == "extract":
            payload = decode_payload(read_source(input_path))
            output = args.output.resolve()
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_bytes(payload)
            print(f"wrote {len(payload)} bytes to {output}")
        elif args.command == "instrument":
            output = args.output.resolve()
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(
                instrument(read_source(input_path)),
                encoding="utf-8",
            )
            print(f"wrote VM-blocking instrumented source to {output}")
        elif args.command == "dump":
            project_root = Path(__file__).resolve().parent.parent
            luau = find_luau(args.luau, project_root)
            graph, stderr = run_dump(
                input_path,
                luau_path=luau,
                timeout=args.timeout,
            )
            output_dir = args.output_dir.resolve()
            normalized = _write_artifacts(graph, output_dir)
            manifest = {
                "input": analyze(input_path).as_dict(),
                "luau": str(luau),
                "schema": graph["schema"],
                "table_count": len(graph["tables"]),
                "stderr": stderr,
            }
            write_json(output_dir / "manifest.json", manifest)
            print(
                f"decoded {len(graph['tables'])} tables into {output_dir}"
            )
        elif args.command == "decompile":
            input_analysis = analyze(input_path)
            if not input_analysis.supported:
                notes = "; ".join(input_analysis.notes) or "unsupported wrapper layout"
                raise MoonVeilError(
                    f"only the tested MoonVeil v1.4.5 layout can be decompiled: {notes}"
                )
            project_root = Path(__file__).resolve().parent.parent
            luau = find_luau(args.luau, project_root)
            graph, dump_stderr = run_dump(
                input_path,
                luau_path=luau,
                timeout=args.timeout,
            )
            normalized = normalize_prototypes(graph)
            protocol, decode_stderr = run_decode_all(
                input_path,
                luau_path=luau,
                timeout=args.timeout,
            )
            decoded = parse_decode_protocol(protocol, normalized)
            recovered = emit_luau(normalized, decoded)
            output = args.output.resolve()
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(recovered, encoding="utf-8")

            compiler = luau.with_name(
                "luau-compile.exe" if luau.suffix.lower() == ".exe" else "luau-compile"
            )
            if compiler.is_file():
                validation = subprocess.run(
                    [str(compiler), "--null", "-O0", "-g0", str(output)],
                    cwd=output.parent,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    timeout=args.timeout,
                    check=False,
                    text=True,
                )
                if validation.returncode != 0:
                    raise MoonVeilError(
                        "generated Luau failed compiler validation:\n"
                        + validation.stderr[-2000:]
                    )

            verification = None
            if not args.no_verify:
                verification = verify_emitted_trace(
                    input_path,
                    recovered,
                    luau_path=luau,
                    timeout=args.timeout,
                )
                if not verification["equivalent"]:
                    raise MoonVeilError(
                        "sandboxed behavior verification failed at event "
                        f"{verification['first_mismatch']}: "
                        f"original={verification['original_event']!r}, "
                        f"recovered={verification['recovered_event']!r}"
                    )

            if args.artifacts:
                artifacts = args.artifacts.resolve()
                artifacts.mkdir(parents=True, exist_ok=True)
                _write_artifacts(graph, artifacts)
                write_json(artifacts / "decoded_prototypes.json", decoded)
                (artifacts / "decode_protocol.txt").write_text(
                    protocol, encoding="utf-8"
                )
                write_json(
                    artifacts / "decompile_manifest.json",
                    {
                        "input": input_analysis.as_dict(),
                        "output": str(output),
                        "luau": str(luau),
                        "prototype_count": len(decoded["prototypes"]),
                        "instruction_count": sum(
                            len(prototype["instructions"])
                            for prototype in decoded["prototypes"]
                        ),
                        "mapped_opcodes": sorted(
                            {
                                instruction["opcode_id"]
                                for prototype in decoded["prototypes"]
                                for instruction in prototype["instructions"]
                                if instruction["opcode_id"] is not None
                            }
                        ),
                        "dump_stderr": dump_stderr,
                        "decode_stderr": decode_stderr,
                        "verification": verification,
                    },
                )
            print(
                f"decompiled {len(decoded['prototypes'])} prototypes and "
                f"{sum(len(p['instructions']) for p in decoded['prototypes'])} "
                f"instruction records into {output}"
            )
            if verification:
                print(
                    "sandbox verification matched "
                    f"{verification['original_event_count']} observable events"
                )
        elif args.command == "import-protocol":
            graph = parse_dump(read_source(input_path))
            output_dir = args.output_dir.resolve()
            normalized = _write_artifacts(graph, output_dir)
            print(
                f"imported {len(graph['tables'])} tables, "
                f"{len(normalized['prototypes'])} prototypes, and "
                f"{len(normalized['constants'])} constants into {output_dir}"
            )
        return 0
    except (MoonVeilError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
