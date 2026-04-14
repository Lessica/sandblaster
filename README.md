# SandBlaster: Reversing the Apple Sandbox

SandBlaster is a tool for reversing (decompiling) binary Apple sandbox profiles. Apple sandbox profiles are written in SBPL (*Sandbox Profile Language*), a Scheme-like language, and are then compiled into an undocumented binary format and shipped. Primarily used on iOS, sandbox profiles are present on macOS as well. SandBlaster is, to our knowledge, the first tool that reverses binary sandbox profiles to their original SBPL format.

The technical report [SandBlaster: Reversing the Apple Sandbox](https://arxiv.org/abs/1608.04303) presents extensive (though a bit outdated) information on SandBlaster internals.

SandBlaster relied on previous work by [Dionysus Blazakis](https://github.com/dionthegod/XNUSandbox) and Stefan Esser's [code](https://github.com/sektioneins/sandbox_toolkit) and [slides](https://www.slideshare.net/i0n1c/ruxcon-2014-stefan-esser-ios8-containers-sandboxes-and-entitlements).

The reverser (in the `reverse-sandbox/` folder) runs on any platform with Python 3.

## Supported iOS Versions

This fork has been **verified to work on iOS 15 through iOS 26** (the latest as of April 2026), covering all binary sandbox profile format variants:

| iOS Version | Format | Header | Profile Ops Offset | Notes |
|---|---|---|---|---|
| 15.0 | `format_version=13` | 12 bytes | 6 | Non-fileset kernelcache; no `states_count` field |
| 15.1–15.7 | `format_version=13` | 14 bytes | 6 | Non-fileset kernelcache; `states_count` field added |
| 16.0–16.2 | `format_version=15` | 14 bytes | 6 | Fileset kernelcache; regex sentinel; `vars_count` adjustment |
| 16.3–17.x | `format_version=16` | 14 bytes | 4 | Fileset kernelcache; standard layout |
| 18.x–26.x | `format_version=18` | 16 bytes | 8 | Fileset kernelcache; `states_flag`, `instructions_count` fields |

> **Note:** iOS 13–14 support exists in the upstream codebase but has not been tested with the unified version handling introduced in this fork. There may be gaps in compatibility for those versions.

## Development Timeline

SandBlaster has been developed and extended by multiple contributors over the years:

| Period | Contributors | Work |
|---|---|---|
| 2017 | Razvan Deaconescu (UPB) | Original SandBlaster implementation for iOS 7–11 |
| 2019 | Cristi Done (UPB) | Extended support to iOS 4–6, 9+, 12; extraction and filter updates |
| 2020–2021 | Dennis Ciupitu, Andrei-Calin Georgescu, Radu Dumitru (UPB) | iOS 13 support; Python 3 migration; code refactoring |
| 2023 | Yarden Hamami (Cellebrite Labs) | [Cellebrite fork](https://github.com/cellebrite-labs/sandblaster): iOS 16.5 and iOS 17 support; entitlements, modifiers |
| 2023–2024 | Lior Halphon (Cellebrite Labs) | C output (`-c`) and Mach-O decompilation (`-m`) support |
| 2024 | Ori Kad | Automated extraction helper (`helpers/extract_sb.py`); iOS 18.1 extraction |
| 2025 | Yarden Hamami (Cellebrite Labs) | iOS 18+ / iOS 26 reverse\_sandbox support; new filters, actions, modifiers |
| 2026 | Lessica (82Flex) &amp; Claude Opus 4.6 | Unified format handling for iOS 15–26; forward-compatible header parsing; robustness fixes for regex, operation node graph, and terminal resolution |

## Installation

SandBlaster requires Python 3 for the reverser (in `reverse-sandbox/`).

## Automated Usage

You can use the helper in `helpers/extract_sb.py` to:

* Download the kernelcache
* Extract the sandbox profiles (using Unicorn emulator)
* Decompile them all in one go

Make sure to install the Unicorn engine first:

```bash
pip install unicorn
```

Then run:

```bash
./helpers/extract_sb.py --version 17.6
```

## Usage

In order to use SandBlaster you need access to the binary sandbox profiles and the sandbox operations, a set of strings that define sandbox-specific actions. Sandbox profiles and sandbox operations are extracted from the kernel sandbox extension.

```bash
# Reverse all binary sandbox profiles.
cd reverse-sandbox/
python3 reverse_sandbox.py -r 18 -o sandbox_operations sandbox_binary_profile -d output_directory/

# Generate Mach-O output (implies C output).
python3 reverse_sandbox.py -r 18 -c -m -o sandbox_operations sandbox_binary_profile -d output_directory/
```

The `-r` flag specifies the iOS major version (e.g. `15`, `16`, `17`, `18`, `26`). This determines which binary format parser is used.

The `-psb` option prints out the sandbox profiles part of a sandbox bundle without doing the actual reversing.

> **Note:** `reverse_sandbox.py` must be run from the `reverse-sandbox/` directory, as it depends on sibling Python modules and the `logger.config` file.

## Internals

The actual reverser is in the `reverse-sandbox/` folder. Files here can be categorized as follows:

* **`reverse_sandbox.py`** — The main script. It parses command line arguments, does basic parsing of the input binary file (extracts header, sections, and profile tables) and calls the appropriate functions from the other modules. Contains `SandboxData` which handles all format variants (iOS 13–18+) with version-aware offset computation.
* **`operation_node.py`** — The core of the implementation. It provides functions to build the rules graph corresponding to the sandbox profile and to convert the graph to SBPL. Includes `resolve_effective_terminal()` for correctly handling non-terminal default nodes across format versions. It is called by `reverse_sandbox.py`.
* **`sandbox_filter.py`** — Sandbox filters (i.e. match rules inside sandbox profiles), along with configuration in `filters.json`, `filter_list.py` and `filters.py`. Includes format-version-aware entitlement filter indirection for iOS 16.0–16.2. Filter-specific functions are called by `operation_node.py`.
* **`sandbox_regex.py`** and **`regex_parser.py`** — Regular expression reversing. `regex_parser.py` is the back-end parser that converts the binary representation to a basic graph. `sandbox_regex.py` converts the graph representation (an automaton) to an actual regular expression string. Called by `reverse_sandbox.py` for parsing regular expressions; the resulting list is passed through `operation_node.py` to the filter handling code. Includes bounds checking and cycle-detection fixes for robustness across all format versions.
* **`reverse_string.py`** — Handles the string format used since iOS 10. The primary `SandboxString` class is used in `sandbox_filter.py`.
* **`logger.config`** — Logging configuration. By default, `INFO` and higher-level messages are printed to the console, while `DEBUG` and higher-level messages are written to the `reverse.log` file.

## C and Mach-O Output

SandBlaster supports decompilation of the sandbox into a C file (`-c`/`--c_output`) rather than Apple's Scheme format. Each operation name is mapped to a function, with `*` replaced by `$` in function names. While the C output itself is not very readable, it can be compiled into a native executable (either manually or by using the `-m`/`--macho` flag), which can then be decompiled using Hex-Rays Decompiler or a similar tool.

Example output from Hex-Rays:

```c
long dynamic_code_generation()
{
  if ( !entitlement_is_bool_true("dynamic-codesigning") )
    return deny("message 'MAP_JIT requires the dynamic-codesigning entitlement'");
  if ( !process_attribute("is-sandboxed") || process_attribute("is-protoboxed") )
    return deny("message 'MAP_JIT requires sandboxing'");
  return allow("");
}

...

long file_write_data()
{
  if ( file_attribute("sip-protected") )
    return deny("sip-override");
  if ( storage_class_extension("0") )
    return allow("");
  if ( file_attribute("datavault") )
    return deny("sip-override");
  if ( storage_class("MobileBackup") )
  {
    if ( !process_attribute("is-initproc")
      && !process_attribute("is-installer")
      && !signing_identifier("com.apple.filecoordinationd")
      && !entitlement_is_bool_true("com.apple.private.security.storage.MobileBackup") )
    {
      return deny("sip-override");
    }
    goto node_835;
  }
  if ( storage_class("MobileStorageMounter") )
  {
     ...
```

## License

SandBlaster is licensed under the 3-clause BSD license. See `LICENSE` for details.
