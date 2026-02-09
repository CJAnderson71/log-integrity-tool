## Log Integrity Verification Tool

This tool verifies the integrity of log files by computing and tracking cryptographic hashes (SHA-256). It can detect potential tampering by comparing current hashes to a stored baseline.

### Features

- **Directory or file input**: Accepts a single log file or an entire directory of log files.
- **SHA-256 hashing**: Uses a cryptographic hash function to fingerprint each file.
- **Baseline storage**: On first use, stores computed hashes as a baseline in a JSON database.
- **Subsequent verification**: On later runs, compares current hashes to the baseline and reports discrepancies.
- **Tamper detection**: Reports modified, missing, and newly added files.
- **Manual re-initialization**: Allows you to rebuild the baseline intentionally when log sets are rotated or changed.

### Installation

You need Python 3.7+.

From the directory containing `log_integrity_tool.py`:

```bash
python3 -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate
pip install -r requirements.txt
```

> The script uses only the Python standard library; `requirements.txt` is provided for completeness.

### Usage

From the directory containing `log_integrity_tool.py`:

```bash
python3 log_integrity_tool.py /path/to/logs
```

- **First run (auto-initialize)**:
  - If no database file exists, the tool will build a baseline of hashes and store it in `.log_integrity_db.json` in the current working directory.
- **Subsequent runs (auto-verify)**:
  - If the database file exists, the tool will verify the current hashes against the stored baseline.

### Explicit modes

- **Initialize baseline explicitly**:

```bash
python3 log_integrity_tool.py /path/to/logs --init
```

Fails if the database file already exists (to avoid accidental overwrite).

- **Verify against existing baseline**:

```bash
python3 log_integrity_tool.py /path/to/logs --verify
```

Requires that the database file already exists.

- **Manually re-initialize (reset baseline)**:

```bash
python3 log_integrity_tool.py /path/to/logs --reinit
```

Overwrites any existing database with hashes of the current files. Use this intentionally when you know the current state should become the new trusted baseline (e.g., after log rotation).

### Database location

By default, the integrity database is stored as `.log_integrity_db.json` in the current working directory. You can override this with `--db-path`:

```bash
python3 log_integrity_tool.py /path/to/logs --db-path /secure/location/log_db.json
```

The tool attempts to create the database file with restrictive permissions (read/write for the current user only) on POSIX systems.

### Exit codes

- **0**: Verification succeeded (no modified or missing files detected), or baseline successfully (re)initialized.
- **1**: Verification completed and detected potential tampering (modified or missing files).
- **2**: Usage error or I/O problem (e.g., missing target, missing DB when `--verify` is requested).

