# Private-Key Hard Drive Scanner

`Scanner.py` is a single-file Python utility that recursively scans a directory tree for **validated Bitcoin Wallet Import Format (WIF) private keys**. It is designed for security audits on Linux and Windows systems and uses only the Python standard library.

## What was fixed in this update

- Replaced loose Base58 matching with real Bitcoin WIF detection.
- Added Base58Check decoding and checksum validation so random Base58-looking text is not reported as a key.
- Removed the previous placeholder-style WIF conversion, which only prepended text and did not create or validate WIF data.
- Added safer filesystem traversal that handles inaccessible files and directories without aborting the whole scan.
- Added validation for negative `--max-size` values.
- Made output-file write failures return a non-zero exit code.
- Updated this README to describe the current behavior accurately.

## Requirements

- Python 3.10 or newer.
- Linux or Windows.
- No third-party packages.

## Usage

```bash
python Scanner.py /path/to/scan
```

Quiet scan with an output file:

```bash
python Scanner.py /path/to/scan --quiet --output keys.txt
```

Show validation metadata for each detected WIF key:

```bash
python Scanner.py /path/to/scan --show-wif
```

Limit scanning to files at or below a size in megabytes:

```bash
python Scanner.py /path/to/scan --max-size 20
```

Control worker threads:

```bash
python Scanner.py /path/to/scan --workers 8
```

## Command-line options

| Option | Description |
| --- | --- |
| `path` | Directory to scan. Defaults to the current directory. |
| `-q`, `--quiet` | Suppress progress messages. Results are still printed. |
| `-o FILE`, `--output FILE` | Write detected WIF keys to a UTF-8 text file, one key per line. |
| `--show-wif` | Print whether each validated WIF key is compressed or uncompressed. |
| `--workers N` | Number of scanner threads. Values lower than 1 are clamped to 1. |
| `--max-size MB` | Skip files larger than the provided megabyte value. Negative values are rejected. |

## Detection behavior

The scanner looks for candidate WIF strings that start with `5`, `K`, or `L`, then validates each candidate by decoding Base58Check and verifying:

1. The checksum is correct.
2. The network/version byte is Bitcoin mainnet private-key byte `0x80`.
3. The payload contains a 32-byte private key.
4. Compressed keys include the required trailing `0x01` marker.

Only keys that pass all validation steps are reported.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Scan completed, even if no keys were found. |
| `1` | Invalid directory, invalid command input, or output-file write failure. |

## Safety notes

- Detected private keys are sensitive. Store output files securely and remove them when no longer needed.
- The scanner does not follow symlinked directories, which helps avoid unexpected traversal loops.
- Run with the least privileges needed to read the directories being audited.
