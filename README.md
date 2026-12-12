# memory-doctor

Safe maintenance for file-based AI agent memory.

memory-doctor is a Python CLI for inspecting, organizing, and maintaining file-based AI agent memory.

It checks memory files against configurable byte budgets, identifies potentially stale information, moves selected entries into verifiable detail files, and supports recovery from backups.

The tool uses Python 3's standard library only. It does not require external dependencies, API keys, network access, or external AI services.

Release: 1.2.0
Internal development version: v8.3
Plan file format version: 8

Design principles

1. Preserve original information. Moving an item never intentionally discards its original text. Operations that remove detail blocks require additional safeguards.
2. Fail closed. Invalid UTF-8, unexpected file changes, broken references, incompatible plans, and unresolved operation states stop affected write operations.
3. Review before writing. Write commands default to dry-run where applicable. Destructive repair operations require a reviewed plan.
4. Verify integrity. SHA-256 hashes, backups, read-back verification, and operation journals support integrity checking and recovery.
5. Avoid semantic rewriting. The tool does not summarize, reinterpret, or rewrite memory entries using AI.

Important: memory-doctor cannot prevent another agent or editor from changing files at the same time. Stop other writers before running commands that modify files.

⸻

What it does

| Command | Purpose | Writes data? |
|---|---|---|
| check | Check file sizes, references, and integrity | No |
| stale | Identify potentially outdated entries | No |
| overflow-plan | Generate a proposed move plan | Plan file only |
| apply | Move selected entries to detail files | Only with --yes |
| restore | Restore a previous memory file | Only with --yes |
| repair | Inspect and resolve integrity problems | Only with --yes |
| unlock | Inspect or remove an operation lock | Only with --yes |
| update-check | Check GitHub for a newer release | No (the only command that uses the network; "auto" mode replaces the program file after verification and a backup) |

The tool does not automatically delete stale information.

Supported file layout

A typical workspace might contain:

```
workspace/
├── MEMORY.md
├── memory/
│   ├── 2026-12-08.md
│   └── 2026-12-09.md
├── people/
│   └── INDEX.md
├── groups/
│   └── INDEX.md
├── memory-overflow/
└── memory-doctor-archive/
```

* MEMORY.md is the main memory file.
* memory/ contains dated activity logs.
* memory-overflow/ stores details moved out of the main file.
* memory-doctor-archive/ stores orphaned detail blocks placed in archival storage.
* Index files can be included in size checks.

Paths and size limits are configurable.

Use one overflow directory per main memory file. Sharing an overflow directory between unrelated memory files is not supported.

⸻

Requirements

* Python 3.9 or later. This floor is derived from reading the source, not a tested guarantee for every version in that range: the code calls `pathlib.Path.is_relative_to()` (added in Python 3.9) with no fallback, and no feature requiring 3.10 or later was found. Actually verified by running: the test suite on Python 3.12.3 (Linux) only; Python 3.9–3.11 have not been run.
* Python standard library only. No package installation is required.
* Access to the memory files being maintained.
* Operating system: verified on Linux only. Running on native Windows (outside WSL) is unverified. Where `/proc` is unavailable, the lock's environment identifier falls back to a `platform:` value; that fallback does not make locks interchangeable across environments.

Quick start

From the directory containing memory_doctor.py:

```bash
python3 memory_doctor.py check
python3 memory_doctor.py stale
python3 memory_doctor.py overflow-plan
```

These commands inspect memory or generate a plan. They do not modify MEMORY.md.

Review a move plan

Generate a plan:

```bash
python3 memory_doctor.py overflow-plan \
  --output overflow-plan.json
```

Preview the planned changes:

```bash
python3 memory_doctor.py apply \
  --plan overflow-plan.json
```

Apply the reviewed plan:

```bash
python3 memory_doctor.py apply \
  --plan overflow-plan.json \
  --yes
```

Before applying a plan:

* Review every selected entry.
* Verify the protected sections.
* Confirm that essential rules and active decisions will remain available.
* Stop other agents or programs that may edit the memory file.
* Ensure that the backup location is writable.

The plan becomes invalid if the source file or effective configuration changes after its creation.

Candidates are taken in largest-saving order until the projected size fits the budget. The plan output prints, for every selected entry, a `selection_reason` stating its rank among the movable candidates and the bytes it saves; the same text is recorded in the plan JSON, so a reviewer can see why each entry was chosen without re-deriving the selection.

If the file is over budget but nothing can be selected, the plan still exits with a warning code, and the plan's warnings explain why: how many entries are excluded by the protection settings (broken down by reason), how many are below `minimum_item_bytes`, and how many would not shrink because the reference line left behind is not shorter than the entry itself.

⸻

How memory overflow works

memory-doctor moves eligible top-level list items from MEMORY.md into a detail file.

Before

```
## Current issues
- Build procedure details: The import failed during
  testing. This entry contains the full investigation,
  previous attempts, observations, and follow-up tasks.
```

After

The main file retains a title and a reference:

```
## Current issues
- Build procedure details（詳細: memory-overflow/memory_detail_2026-12-09.md#ovf-0123456789ab）<!-- memory-doctor-ref: ovf-0123456789ab hv:2 raw:<64-character-sha256> norm:<64-character-sha256> -->
```

The detail file retains the original entry under an ID-bearing heading:

```
### Current issues — Build procedure details <!-- memory-doctor-id: ovf-0123456789ab -->
- Build procedure details: The import failed during
  testing. This entry contains the full investigation,
  previous attempts, observations, and follow-up tasks.
```

The hash values in this example are placeholders, not valid production hashes.

The detail reference path is relative to the directory containing the main memory file.

The #ovf-... suffix is an item identifier, not a Markdown anchor. To locate an item, search the detail file for its memory-doctor-id comment.

Important limitation

Moving an entry out of MEMORY.md means that it may no longer be loaded automatically by the agent.

A valid reference does not guarantee that an agent will read the referenced detail before making a decision.

Keep essential instructions, prohibitions, permissions, operating rules, and active decisions in the always-loaded memory.

⸻

Supported Markdown structure

The unit of movement is a top-level list-item block.

Supported structures include:

* Unindented Markdown bullets and numbered list items.
* Nested lists belonging to a parent item.
* Continuation lines.
* Tables directly following an item without an intervening blank line.
* Fenced code blocks using backticks or tildes.

An item ends at the next top-level list item, section boundary, or a separate unindented paragraph or table following a blank line.

The parser processes fenced code blocks before identifying headings and list items. List-like text inside a fenced code block is not treated as a separate item.

Unclosed code fences prevent plan creation and application.

Four-space-indented code blocks are not fully supported. The tool reports relevant indented lines as an advisory notice.

Text and list items appearing before the first Markdown heading are not selected for movement.

Stable item identifiers

Each movable item receives an identifier such as:

```
ovf-0123456789ab
```

The identifier is derived from:

* The complete heading hierarchy.
* The normalized item content.
* The occurrence number among items with identical content in the same heading hierarchy.

Inserting a different item before an existing item does not change the existing item's ID.

However, inserting another identical item before it may change its occurrence number and therefore its ID.

⸻

Protecting important memory

memory-doctor supports several protection mechanisms.

Protected sections

Configure protected_sections to identify sections that must not be moved.

Protection applies to the item's heading and its parent headings.

Configured protected-section names must match actual headings after the tool's documented title normalization. If a configured name does not match, plan creation and application are aborted.

An empty protected_sections configuration prevents apply.

Protected keywords

The default exclusion keywords include Japanese and English expressions commonly associated with prohibitions, requirements, and conditions.

Examples include:

```
禁止
不可
しない
ただし
必ず
必須
のみ
must not
never
only if
required
always
```

Keyword detection is based on substring matching.

This is deliberately conservative, but it cannot understand every instruction or distinguish every linguistic context.

Keyword exclusion alone is not sufficient protection for critical rules.

Keep marker

An item containing this marker cannot be selected for movement:

```
<!-- memory-doctor:keep -->
```

Allowlist mode

For stricter operation, configure:

```json
{
  "overflow_plan": {
    "allowlist_mode": true
  }
}
```

In allowlist mode, only entries explicitly containing the following marker are eligible:

```
<!-- memory-doctor:allow -->
```

For memory files containing business rules, permissions, and important operational decisions, allowlist mode is recommended.

The default remains the traditional exclusion-based selection mode for compatibility.

⸻

Integrity verification

memory-doctor uses two SHA-256 hashes.

Raw hash

The raw hash represents the extracted item text without Unicode normalization, newline conversion, or line-ending whitespace removal.

The extraction boundary excludes surrounding blank lines and the detail-file heading.

A raw-hash match verifies the defined item-text range, not the entire containing file.

Normalized hash

The normalized hash applies:

1. Newline normalization to LF.
2. Unicode NFC normalization.
3. Removal of trailing whitespace from individual lines.

The current reference format records both values using hash version 2.

Verification results

| Status | Meaning |
|---|---|
| OK | The reference can be verified |
| BROKEN | Missing target, missing item, or invalid content |
| NORMALIZED_ONLY | Raw hash differs, but normalized hash matches |
| LEGACY | A supported legacy reference verifies successfully |
| LEGACY_AMBIGUOUS | A legacy reference matches only after normalization, without sufficient provenance |
| ORPHAN | A detail block has no corresponding reference or move record |
| UNAPPLIED | An interrupted move remains unresolved |
| DUPLICATE | An item is retained in both the main memory and detail storage |
| REPAIR_JOURNAL | An unfinished repair operation requires attention |
| NOTICE | Advisory information that does not itself indicate an integrity failure |

NORMALIZED_ONLY is not considered a successful integrity verification.

For example, converting line endings inside a detail block from LF to CRLF changes the raw hash even when the normalized content remains identical.

The current implementation preserves line-ending differences during reading so this condition can be detected.

Changes outside the defined item-text range, including the detail-file wrapper, do not necessarily change the item hash.

Legacy references

References without a hash-version field may originate from versions that used different hashing conventions.

Where a move record establishes the original hash format, verification uses that format.

When no provenance exists:

* A raw-hash match can be accepted as a legacy raw reference.
* A normalized-only match is reported as LEGACY_AMBIGUOUS.
* Failure under both forms is reported as BROKEN.

LEGACY_AMBIGUOUS produces a warning rather than silently being classified as verified.

⸻

Checking memory

Run:

```bash
python3 memory_doctor.py check
```

For JSON output:

```bash
python3 memory_doctor.py check --json
```

The check covers:

* Configured memory-file budgets.
* Daily-log warning thresholds.
* Overflow storage usage.
* Reference paths and item hashes.
* Orphaned and duplicated detail blocks.
* Interrupted move records.
* Unfinished repair journals.
* Recorded acceptance of unresolved journals.

Reference verification opens the file named by the reference itself. Finding an identical item ID somewhere else does not make a broken path valid.

Backups are excluded from overflow scanning and from the spare-copy evidence used for destructive repair.

Exit codes

| Code | Meaning |
|---|---|
| 0 | Successful operation, without outstanding conditions requiring a nonzero result |
| 1 | Budget or warning condition, or an operation that cannot achieve the target budget |
| 2 | Execution error or missing required repair plan |
| 3 | Safety abort before the intended modification |
| 4 | Partial failure; inspect the reported state |
| 5 | Restore conflict or unverifiable restore state |
| 6 | Integrity problems remain |

Not every exit code applies to every command.

For check, integrity failures take priority over budget warnings.

A nonzero result from a write command does not necessarily mean that no files changed. Inspect the JSON report, particularly the operation status and partial-failure information.

⸻

Finding stale memory

Run:

```bash
python3 memory_doctor.py stale
```

To use a fixed date:

```bash
python3 memory_doctor.py --today 2026-12-09 stale
```

The tool can identify candidates based on:

* Expired dates in deadline sections.
* Old reference dates in current-issue sections.
* Old dates recorded within individual issue entries.
* Similar subjects appearing in current and resolved sections.

Subject similarity uses character bigrams and the Dice coefficient.

These are candidates for human review, not confirmed obsolete facts.

stale does not delete or rewrite any entry.

Section names and the Muse preset

By default, stale looks for the sections named by `stale.current_problems_heading`, `stale.deadlines_heading`, and `stale.resolved_heading` (現在の問題 / 期限 / 解決済み）. A memory file that uses a different layout gets only "section not found" warnings and no candidates. Each heading setting also accepts a list of names, tried in order; an empty list disables that check without a warning.

For the standard Muse memory layout (Facts / Preferences / Commitments), set:

```json
"stale": { "preset": "muse" }
```

The `muse` preset adds Facts (current problems), Commitments (deadlines), and Resolved (resolved) as fallbacks after the configured headings, so both layouts work with one configuration. An unknown preset name is a configuration error.

⸻

Restoring memory

Every successful move creates a dated backup and an associated move record.

Example:

```
MEMORY.md.bak-20261209-103000
MEMORY.md.bak-20261209-103000.moves.json
```

Preview restoration

```bash
python3 memory_doctor.py restore \
  --backup /path/to/MEMORY.md.bak-20261209-103000
```

Restore

```bash
python3 memory_doctor.py restore \
  --backup /path/to/MEMORY.md.bak-20261209-103000 \
  --yes
```

Restore is a dry-run by default.

The tool verifies the current memory state against the associated move record before replacing the file.

If the memory has changed unexpectedly, or the move record is missing, restoration is refused by default.

Force restoration

Force restoration can overwrite changes made after the backup.

First review the difference:

```bash
python3 memory_doctor.py restore \
  --backup /path/to/MEMORY.md.bak-20261209-103000 \
  --force \
  --show-diff
```

The preview provides a diff_digest.

To force the restoration, specify the exact digest obtained from the reviewed preview:

```bash
python3 memory_doctor.py restore \
  --backup /path/to/MEMORY.md.bak-20261209-103000 \
  --force \
  --yes \
  --confirm-diff <reviewed-diff-digest>
```

The digest must match the current difference at execution time.

Cleaning detail copies

By default, restore does not delete the moved detail blocks.

Consequently, the subsequent integrity check may report DUPLICATE.

To request cleanup during restoration:

```bash
python3 memory_doctor.py restore \
  --backup /path/to/MEMORY.md.bak-20261209-103000 \
  --yes \
  --clean-details
```

Cleanup checks for remaining references and creates detail backups before removing blocks.

Restoration and cleanup are separate steps internally. A partial failure can leave the main memory restored while some detail cleanup remains incomplete.

⸻

Repairing integrity problems

Preview

```bash
python3 memory_doctor.py repair
```

Standard repair with a reviewed plan

```bash
python3 memory_doctor.py repair \
  --output repair-plan.json
python3 memory_doctor.py repair \
  --yes \
  --plan repair-plan.json
```

This is the recommended workflow for ordinary repair.

Certain non-destructive move-record completion operations may run without a plan. Operations that remove detail blocks require a plan.

A plain:

```bash
python3 memory_doctor.py repair --yes
```

is not a substitute for a reviewed repair plan when block removal is involved.

Purging orphaned blocks

Orphaned blocks are preserved by default.

Physical deletion requires an explicit flag and a plan created with the same flag.

```bash
python3 memory_doctor.py repair \
  --purge-orphans \
  --output purge-plan.json
python3 memory_doctor.py repair \
  --purge-orphans \
  --yes \
  --plan purge-plan.json
```

Deletion requires evidence of an exact raw-text copy elsewhere.

The tool evaluates the result of deleting the entire candidate group, rather than independently treating candidates as one another's spare copies.

If no exact copy exists outside the deletion group, at least one candidate is retained.

The spare-copy condition is verified again during execution. If a previously available copy disappears, the deletion set can be reduced to preserve the text.

Archiving orphaned blocks

Archiving moves orphaned blocks into dedicated storage rather than permanently deleting them.

```bash
python3 memory_doctor.py repair \
  --archive-orphans \
  --output archive-plan.json
python3 memory_doctor.py repair \
  --archive-orphans \
  --yes \
  --plan archive-plan.json
```

Archived content is verified before its original detail block is removed.

The archive index records:

* Item ID.
* Original detail file.
* Raw content hash.
* Archive file.
* Archive timestamp.

Archive storage is separate from ordinary backup storage.

Listing archived items

```bash
python3 memory_doctor.py repair --list-archived
```

Restoring an archived item

Preview:

```bash
python3 memory_doctor.py repair \
  --unarchive ovf-xxxxxxxxxxxx
```

Execute:

```bash
python3 memory_doctor.py repair \
  --unarchive ovf-xxxxxxxxxxxx \
  --yes
```

Unarchive verifies the indexed archive file and its raw content hash.

It also verifies that the restored detail block was written correctly before removing the archived copy.

An archive file containing the same item ID is not accepted as a substitute unless it is the correct, verified indexed copy.

⸻

Repairing reference hashes

Reference-hash repair uses the exclusive --rehash mode.

It does not simultaneously run ordinary repair operations such as duplicate removal.

Legacy-format migration

Supported, verifiable legacy references can be migrated to the current hash format.

```bash
python3 memory_doctor.py repair --rehash
```

For a state containing only eligible legacy-format migrations:

```bash
python3 memory_doctor.py repair \
  --rehash \
  --yes
```

This plan-free path is limited to migrations that do not require accepting changed content.

NORMALIZED_ONLY and LEGACY_AMBIGUOUS

These cases require a reviewed plan because the current bytes are being accepted as authoritative.

```bash
python3 memory_doctor.py repair \
  --rehash \
  --output rehash-plan.json
python3 memory_doctor.py repair \
  --rehash \
  --yes \
  --plan rehash-plan.json
```

BROKEN references

A broken reference requires explicit acceptance of edits.

```bash
python3 memory_doctor.py repair \
  --rehash \
  --accept-edits \
  --output broken-plan.json
python3 memory_doctor.py repair \
  --rehash \
  --accept-edits \
  --yes \
  --plan broken-plan.json
```

The tool attempts to compare the current detail against the original text.

If the original text is unavailable, or if the current detail is shorter than the original, automatic acceptance is refused unless the documented --force recovery path is also used.

Force rehash does not recover lost original information. It changes which content is treated as authoritative.

Previous hash values and the reason for the update are preserved in rehash history.

When no move record exists, history is stored in:

```
.memory-doctor-rehash-history.json
```

⸻

Interrupted operations and journals

Repair operations use a journal to record their progress.

The journal records file hashes and intended changes so interrupted operations can be reviewed.

A later run distinguishes:

* Already processed files.
* Files still awaiting processing.
* Files in an unknown state.

Unknown states stop automatic recovery.

Inspect an unresolved journal

```bash
python3 memory_doctor.py repair --close-journal
```

Manually close the journal

```bash
python3 memory_doctor.py repair \
  --close-journal \
  --yes
```

Manual closure accepts an unresolved state; it does not prove that the underlying data is correct.

Before closure, affected files are backed up.

The tool records the acceptance in:

```
.repair-journal-audit.json
```

A CLOSED_UNRESOLVED record remains visible to later check operations as a notice.

Audit records are written before the journal is marked closed. Repeated attempts do not intentionally duplicate an entry for the same journal ID.

⸻

Lock management

Write operations use a lock file:

```
.memory-doctor.lock
```

The lock records the process ID, host, execution environment, and creation time.

The tool uses environment identity and process checks to decide whether an abandoned lock can be recovered safely.

Locks from another host, incompatible execution environment, or unknown state are not automatically removed.

Inspect the lock:

```bash
python3 memory_doctor.py unlock
```

Remove a lock when safe:

```bash
python3 memory_doctor.py unlock --yes
```

A lock owned by a confirmed living process is not removed by ordinary unlock.

Force removal is available:

```bash
python3 memory_doctor.py unlock \
  --force \
  --yes
```

Forced unlock can permit conflicting writers. Use it only after confirming that no active operation needs the lock.

The lock is cooperative: it protects against competing memory-doctor operations, not unrelated editors or agents.

⸻

Configuration

Configuration is stored in a JSON file.

By default, the tool reads config.json next to the program.

A sample configuration is provided as config.example.json.

Use another configuration:

```bash
python3 memory_doctor.py \
  --config /path/to/config.json \
  check
```

Important configuration fields:

| Field | Purpose |
|---|---|
| files | Files and their byte budgets |
| daily_logs | Daily-log directory, filename pattern, and warning threshold |
| memory_file | Main memory file |
| overflow_directory | Destination for moved details |
| archive_directory | Dedicated orphan archive directory |
| base_dir | Base directory for resolving relative paths |
| stale | Stale-detection rules |
| overflow_plan | Candidate selection, protection rules, and plan settings |
| apply.backup_directory | Backup destination |
| update.mode | How update-check reacts to a newer release: off / notify (default) / auto |

Memory budget

The default main-memory budget is 12,000 bytes.

This is a conservative operational default chosen for this tool, not an official limit imposed by Claude Code, OpenClaw, or another AI platform.

Adjust it to match the actual platform and workflow.

The tool measures bytes rather than estimating tokens.

Minimum movable entry size

`overflow_plan.minimum_item_bytes` defaults to 400 bytes. The reference line that replaces a moved entry — its title, the detail path, the item ID, and two 64-character hashes — is roughly 300 bytes long (311 bytes in one measured layout), so an entry at or below that size cannot shrink the memory file at all. The earlier default of 200 was below the reference line and therefore admitted entries that could never save space; 400 leaves a real margin, so every planned move actually saves bytes.

Path handling

Relative paths use base_dir when configured; otherwise they use the configuration file's directory.

References written into the memory file are relative to the memory file's directory.

Writing commands reject unsafe path layouts, including documented overlapping storage directories and symbolic links to files being modified.

⸻

Backups and data protection

Backups are created before destructive changes.

Main-memory backups use names such as:

```
MEMORY.md.bak-20261209-103000
```

Move records use the corresponding name:

```
MEMORY.md.bak-20261209-103000.moves.json
```

If a backup name already exists, the tool creates a unique filename rather than overwriting it.

Generated sensitive files are created with restricted permissions (0600) where supported.

These include backups, move records, plans, journals, and archive metadata.

Sensitive information

Memory files may contain private operational information.

Backups and detail files contain copies of that information.

Do not commit them to a public Git repository.

Use .gitignore appropriately and verify the tracked file list before publishing.

File permissions and .gitignore are not a substitute for reviewing what is actually published.

Backup retention

Automatic backup deletion is not implemented.

Retention and disposal must be managed separately.

Do not remove backups or archives while unresolved operations still depend on them.

⸻

Testing

Run the test suite:

```bash
python3 -m unittest discover -s tests -v
```

The development test coverage includes:

* Backup failure handling.
* Move and restore round trips.
* Reference integrity verification.
* Protected sections and item exclusions.
* Plan and configuration change detection.
* Interrupted operations and journal recovery.
* Duplicate and orphan handling.
* Archive and unarchive verification.
* Exact raw-hash requirements for destructive operations.
* CRLF and LF line-ending behavior.
* Invalid UTF-8 rejection.
* Symbolic-link safety checks.
* Lock recovery restrictions.
* Legacy hash compatibility.
* Repair and rehash plan separation.

See [docs/TESTING.md](docs/TESTING.md) for the full list of what the tests cover, organized by feature.

Release validation

The reported v8.3 release validation covered:

* 116 existing tests.
* 14 additional safety regression tests.
* 6 upgrade-generator self-checks.
* A move-and-restore round trip using a copy of real data, with byte-for-byte comparison.

That is 136 reported successful test checks.

These figures describe the development and audit report, not a test run performed by the reader.

For independently verifiable release evidence, associate the results with the tested source commit, execution environment, and retained test logs. The evidence recorded for this release is in [docs/AUDIT.md](docs/AUDIT.md).

Passing tests does not eliminate the documented concurrent-editing and unsupported-Markdown limitations.

⸻

Updating

Show the installed version:

```bash
python3 memory_doctor.py --version
```

Check whether a newer release exists:

```bash
python3 memory_doctor.py update-check
```

`update-check` is the only command that uses the network. Every other command (check, stale, overflow-plan, apply, restore, repair, unlock) works entirely offline, exactly as before.

What update-check does after the check is the owner's choice, set as `update.mode` in the configuration:

| Mode | Behavior |
|---|---|
| off | Does not check at all |
| notify (default) | Reports the new version and its release page; downloads nothing, changes nothing |
| auto | Downloads the new memory_doctor.py, verifies it (Python syntax check, and its declared TOOL_VERSION must match the release), keeps the current file as memory_doctor.py.bak-<old version>, and only then replaces the file atomically |

Nothing updates automatically unless "auto" is chosen explicitly. Any other `update.mode` value is a configuration error.

To update by hand: with a git checkout, `git pull`. With a release download, replace only `memory_doctor.py`; your configuration (config.json) and your memory files (memory, detail files, and backups) are not part of the program file and stay in place.

Compatibility: as long as the plan file format version (`plan_version`, currently 8) does not change, plans, configuration, and data written by an older release keep working in a newer one. A change to the format version is always called out in the changelog.

⸻

Version 1.2.0

Version 1.2.0 adds version display and an owner-controlled update check for people who already installed the tool. It changes no safety behavior; the plan file format remains version 8 (the new `tool_version` field in check output and plan JSON is additive only).

1. `--version` prints the tool version, and check output and plan JSON now carry `tool_version`.
2. New command `update-check`: the only command that uses the network. It compares the installed version with the latest GitHub release and then follows `update.mode` — "off" (do not check), "notify" (default; report only), or "auto" (download, verify, back up, and replace). Nothing updates silently.

Version 1.1.0

Version 1.1.0 is a usability release based on a hands-on review by an independent Muse user who ran the full workflow (check, stale, overflow-plan, apply, restore) against a copy of real memory. It changes no safety behavior and no file formats; the plan file format remains version 8.

1. `minimum_item_bytes` now defaults to 400 (was 200, below the roughly 300-byte reference line, so it admitted entries that could never shrink the file).
2. A plan that selects nothing now explains why, with counts per cause, instead of only returning a warning exit code.
3. stale gained a `muse` preset for the standard Muse memory layout (Facts / Commitments / Resolved fallbacks), and heading settings accept lists of candidate names. Without this, stale silently found nothing in the standard layout.
4. stale's warnings and reasons are now in English, like the rest of the tool's output (they were Japanese in 1.0.0).
5. Every selected plan entry now carries a `selection_reason` (rank in largest-saving order and the bytes saved), printed by overflow-plan and recorded in the plan JSON.

Version 1.0.0

Public version 1.0.0 corresponds to internal development version v8.3.

The plan file format remains version 8.

Main safety improvements in v8.3

1. Exact newline preservation: File reading no longer silently converts CRLF to LF during integrity-sensitive operations.
2. Strict removal checks: Operations removing detail blocks use exact raw-content comparisons.
3. Operation-specific plans: Repair and rehash plans cannot be substituted for one another; destructive operation modes must match their reviewed plans.
4. Archive verification: Archived blocks are restored only from verified indexed copies.
5. Read-back verification: Unarchive verifies the restored block before removing the archived text.
6. Clear abort behavior: Unsafe existing detail mismatches produce a safety abort rather than an unrelated execution error.
7. Restricted file creation: Sensitive temporary files are created with private permissions from the beginning.
8. Protected move records: Rehash updates preserve backups and maintain audit history.
9. CRLF-aware application: Moving selected entries does not intentionally rewrite unrelated lines into another newline format.
10. Strict journal verification: A journal's done flag is not trusted when the actual file hash contradicts it.
11. Invalid UTF-8 rejection: Destructive operations reject malformed UTF-8 rather than silently replacing invalid bytes.

Earlier internal releases introduced protected sections, stable item IDs, move records, normalized and raw hashing, repair plans, archives, and operation journals.

See [CHANGELOG.md](CHANGELOG.md) for the full change history.

⸻

Known limitations

Concurrent editing

memory-doctor does not provide exclusive access against external editors or AI agents.

A separate process can modify a file after the final pre-write hash check and before replacement.

Such a race can overwrite external changes.

Stop other writers before using apply, restore, or write-enabled repair.

Cross-host locking is not guaranteed.

Agent retrieval

Moving an entry into detail storage does not guarantee that the agent will retrieve it later.

Keep instructions required for immediate decisions in always-loaded memory.

Markdown parsing

Four-space-indented code blocks are not fully supported.

Unsupported or ambiguous structures must be reviewed rather than assumed safe.

Conservative protection rules

Keyword exclusions are not semantic analysis.

They can miss critical instructions and can exclude harmless text.

Use explicit protected sections, keep markers, or allowlist mode where appropriate.

Recovery boundaries

* A backup does not prevent every possible concurrent-editing race.
* A forced restore may overwrite newer information.
* Forced rehash can accept modified or incomplete content.
* Manually closing an unresolved journal does not repair its underlying inconsistency.
* An archived item remains unresolved until explicitly reviewed or restored.

Scope

memory-doctor does not provide:

* AI-based memory summarization.
* Semantic rewriting or deduplication.
* Automatic removal of stale facts.
* Automatic GitHub publication or synchronization.
* Background monitoring.
* Guaranteed agent retrieval of overflow files.
* Automatic backup retention management.

⸻

Release safety checklist

Before first use on important memory:

* [ ] Run check and inspect the results.
* [ ] Configure and verify protected sections.
* [ ] Consider enabling allowlist mode.
* [ ] Confirm backup and archive destinations.
* [ ] Review the proposed move plan.
* [ ] Verify that no other writer is active.
* [ ] Test move and restore on a copy of the memory.
* [ ] Confirm byte-for-byte restoration.
* [ ] Keep the original backup until the result is verified.

Use production data only after validating the installed code and its behavior in your own environment.

⸻

Documentation

* [README.ja.md](README.ja.md) — Full specification in Japanese.
* [CHANGELOG.md](CHANGELOG.md) — Change history, including the internal development versions.
* [docs/TESTING.md](docs/TESTING.md) — What the test suite covers, organized by feature.
* [docs/AUDIT.md](docs/AUDIT.md) — Release validation evidence: test runs, environment, and source hashes.
* [SPEC_easy.md](SPEC_easy.md) — A plain-language introduction in Japanese.

License

MIT License. See [LICENSE](LICENSE).

This tool rewrites your memory files. Keep your own backup before using it. No warranty.
