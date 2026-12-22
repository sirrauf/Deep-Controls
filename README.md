# DeepControls Version 1.0.0.0

# Mobile Forensic Scanning Payload - Technical Documentation

# Screenshoot Result
![SS 0 ](https://github.com/sirrauf/Deep-Controls/blob/main/Screenshot_2026-12-22-08-16-24-52_84d3000e3f4017145260f7618db1d683.jpg?raw=true)
![SS 1](https://github.com/sirrauf/Deep-Controls/blob/main/Screenshot_2026-12-22-07-53-46-37_84d3000e3f4017145260f7618db1d683.jpg?raw=true)

## Table of Contents
1. [Overview](#overview)
2. [Architecture](#architecture)
3. [Forensic Methodology](#forensic-methodology)
4. [Installation and Setup](#installation-and-setup)
5. [Usage Guide](#usage-guide)
6. [Configuration (Signatures)](#configuration-signatures)
7. [Analyzing Results](#analyzing-results)
8. [Limitations and Professional Considerations](#limitations-and-professional-considerations)

---

## Overview
The Mobile Forensic Scanning Payload is a Python-based diagnostic tool designed to identify Indicators of Compromise (IoCs) on a mobile filesystem. It focuses on detecting hidden files, analyzing suspicious directory structures, and matching file paths against known spyware signatures (e.g., Pegasus, Predator).

## Architecture
The tool follows a modular design:
- **Signature Engine (`signatures.json`)**: A decoupled JSON database containing patterns of known threats and suspicious directories.
- **Scanning Core (`forensic_scanner.py`)**: A recursive engine that traverses the filesystem, applies forensic filters, and logs findings.
- **Reporting Layer**: Generates a JSON-formatted forensic report for further analysis or ingestion into a SIEM/Case Management tool.

## Forensic Methodology
The scanner employs three primary detection vectors:
1. **Hidden File Analysis**: Identification of files starting with `.` (Unix standard), which are often used by malware to hide binaries or configuration files from the user.
2. **Path Anomaly Detection**: Monitoring of high-risk directories (e.g., `/data/local/tmp`) where temporary payloads are typically dropped.
3. **Signature Matching**: String-based matching of filenames and paths against a curated list of spyware footprints.

## Installation and Setup
### Prerequisites
- Python 3.x
- Root/Sudo access (Required for accessing `/data` or `/system` partitions on Android/iOS).

### Setup
1. Clone or move the payload to the target device.
2. Ensure `signatures.json` is in the same directory as `deepcontrols.py.py`.

## Usage Guide
To run the scanner on the current directory:
```bash
python deepcontrols.py
```

To scan a specific system path (requires root):
Modify the `target_dir` variable in `deepcontrols.py` to the desired path (e.g., `/data`).

## Configuration (Signatures)
The `signatures.json` file allows professionals to update threat intelligence without modifying the code.
- `spyware_signatures`: Maps threat names to a list of known filenames or path fragments.
- `suspicious_paths`: List of directories that should trigger a flag if accessed.
- `hidden_patterns`: Regex-like patterns to identify obfuscated files.

## Analyzing Results
The tool outputs a `forensic_report.json` with the following structure:
- `timestamp`: Precise time of the scan.
- `hidden_files`: List of all identified hidden paths.
- `spyware_detected`: Specific matches found and the associated threat name.
- `suspicious_paths`: Directories flagged as high-risk.
- `total_files_scanned`: Quantitative metric for scan coverage.

## Limitations and Professional Considerations
- **Sandbox Constraints**: On non-rooted devices, the scanner is limited to the application's own sandbox.
- **False Positives**: Some system files start with `.` and are legitimate. Professional analysis is required to differentiate between system hidden files and malware.
- **Dynamic Malware**: Modern spyware (like Pegasus) often resides in memory or uses sophisticated obfuscation; filesystem scanning is one part of a broader memory and network forensic analysis.
