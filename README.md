# receipt

Receipt checks whether a signed, witnessed journal accounts for the files in a Git tree. Given an earlier commit, it can also check whether the publisher preserved the earlier release objects.

## Development version 0.7

This branch changes the CLI policy format and removes two standalone APIs. Published 0.6.x packages keep their existing interfaces. Use a checkout of this branch to try the examples below.

## What Receipt verifies

- `receipt.release_chain` checks hash-linked manifests, signed journal prefixes, producer signatures and RFC 3161 witnesses against the configured pins.
- `receipt.sign` signs and verifies Ed25519 payloads. Both `verify_threshold` and `verify_any_generation` require `allow_legacy=False` for new records or `allow_legacy=True` to include retired keys when checking immutable history. The caller makes that distinction.
- `receipt.canonical` — one byte stream per JSON value: canonical JSON with UTF-16 code-unit key order and ECMAScript number formatting. The promise covers values as `json.loads` returns them: exact built-in types, finite floats, integers that convert to finite ECMAScript Numbers, and strings with no explicit surrogate pair. Decoding alone does not ensure this numeric range: `1e400` decodes but canonical serialization refuses it. The module is a byte-identical copy of the pinned upstream serializer, so a subclass (whose own methods choose the bytes), an explicit surrogate pair (spelled apart from the character it encodes), and nesting past the interpreter's recursion limit (a `RecursionError`) behave as they do upstream
- `receipt.append_gate` — a candidate change to an append-only ledger must extend the trusted base exactly: prefix retained, rows valid, releases untouched
- `receipt.corpus` — closed-world binding of a witnessed journal to a committed tree object: every content file bound, every bound file present, every digest exact, and per-gate reproducibility tiers so a declaration is never mistaken for a verification
- `receipt verify` — the outside auditor's command: a clone, commodity tools, one offline fail-closed verdict

Use the producer's workflow verifier for build provenance. For example, verify
[GitHub artifact attestations](https://docs.github.com/en/actions/concepts/security/artifact-attestations)
separately. Receipt does not evaluate [in-toto statements](https://github.com/in-toto/attestation/tree/main/spec)
or prove that a declared workflow ran.

## Using it

From a checkout of Receipt, set `POLICY_SHA256` to the digest of a policy you reviewed independently. Point `--root` at the corpus clone.

```bash
uv run receipt verify --root /path/to/corpus --commit HEAD \
  --policy /path/to/policy.json --expect-policy-sha256 "$POLICY_SHA256"
```

The command selects a commit and prints its full commit and tree OIDs. The
binding pass compares the witnessed journal with that tree's raw blob bytes;
changes to the working tree or index do not change the selected subject.
`--root` names the repository's top level. Without it, the top level is the
nearest directory above the policy, as named, that holds `.git`; the command
refuses when a symlink lies on that walk, the top level included, since a link
committed in the checkout could point it at another repository, or when the
policy path resolves to a file other than the one the walk names, and asks for
`--root`. A history comparison also needs the base commit in that repository:
`--base-ref REF` requires `--expect-commit OID`.

For a specific revision, supply `--expect-commit` or `--expect-tree`. To pin
the anchor set, use `--expect-anchor-set` or include `anchor_set_sha256`
in the pinned policy. A separate anchor pin requires a policy pin.

### Migrating from 0.6

1. Copy the reviewed values of `VerificationSpec` into a UTF-8 JSON object
   with `"schema": "receipt-policy/v1"`. See the [test policy](tests/policy.json)
   for all required fields. Its example fingerprints are placeholders. Supply
   your own independently verified pins, paths, schemas and gate requirements.
2. Write paths as normalized relative POSIX strings and tuples and sets as
   arrays. Each anchor can include an `additional_signers` array of
   `certificate_sha256` and `spki_sha256` pairs. Optional settings include
   `name_repertoire` on both sections, `journal_row_capacity` on `corpus` and
   the top-level anchor pin. Omit an unset anchor pin. An explicit `null` is invalid.
   Missing required fields, unknown or repeated
   fields, and files larger than 1 MiB fail before verification.
3. Review and pin the new file's exact bytes. Formatting changes its SHA-256.
   The CLI checks the digest before parsing. The old `--spec` and
   `--expect-spec-sha256` spellings accept the same JSON and digest.
   Python modules are never executed. Output keeps the `spec` key and stage.
4. Compare the verified commit, tree, anchor set, covered paths and gate
   requirements with your previous run. No change to signed records is needed.

Callers of `receipt.attest` or `receipt.tsa` should keep their pinned 0.6.x
verifier until they have a replacement for their specific workflow or
timestamp policy. Release-chain timestamp checks stay in Receipt.

## Exit status

`receipt verify --help` prints the same list.

| Status | Meaning |
| --- | --- |
| `0` | PASS: every pass the spec configures ran and succeeded. |
| `1` | FAIL: verification ran and refused, or could not finish. That covers a failed custody, binding, declaration or history pass: a release object changed or deleted since `--base-ref`, a base that is not an ancestor of the commit, an `--expect-commit` or `--expect-tree` that is malformed or does not match, and a repository the reader refuses before comparing anything (a shallow clone, a `--commit` it does not hold, a `--root` that is not a repository's top level, a redirecting `GIT_*` variable). It also covers an aborted run and a verdict the command could not print. |
| `2` | USAGE: the command refused before any pass ran, so nothing was verified. That covers an argument argparse rejects, `--base-ref` without `--expect-commit`, `--expect-anchor-set` without `--expect-policy-sha256`, an `--expect-policy-sha256` or `--expect-anchor-set` that is not a SHA-256 digest, a policy that cannot be loaded or does not match `--expect-policy-sha256`, a `--root` that does not exist or is not a directory, a `--policy` path that, without `--root`, goes through a symlink and so leaves the repository ambiguous, and a `--base-ref` that does not resolve to a commit. |

With `--json`, every exit after argument parsing prints one JSON object with a
`verdict` key, unless writing to stdout itself fails; the `receipt.cli`
reference says what is printed then. A status-2 refusal names the `stage` that
refused:
`arguments`, `spec`, `root` or `base-ref`. A status-1 run that aborted or could
not be rendered names `verification` or `render`; every other status-1 run
prints the full verdict. Errors argparse raises itself print its usage message
to stderr and no JSON.

A CI job should fail on any status other than 0. Status 2 means the command
refused before any pass ran. A status-1 verdict names the pass that failed:
`history` for a rewritten release object or a base that is not an ancestor of
the commit, and `custody` for a repository the reader refused before it compared
anything. A status-2 refusal with `"stage": "base-ref"` means this clone does
not resolve the base: the job did not fetch the ref it names, the recorded ref
is wrong, or the history that held it is gone. After a force-push drops that
history, a full clone that does not hold the base cannot resolve it, so status 2
does not clear the history. A clone that still holds the old commit resolves it,
and the history pass refuses it as a non-ancestor with status 1. Fetch the base
and run again before drawing a conclusion, and treat a base you cannot fetch as
a possible rewrite. The command resolves the base as `<ref>^{commit}`, so pass a
commit ID or a ref, not a `:/<text>` search. The reader refuses a shallow clone,
which `actions/checkout` makes by default, before it reads the base, with status
1 and `shallow repositories are unsupported`; use `fetch-depth: 0`. `--help` and
`--version` exit 0.

## What this verdict speaks for

A PASS establishes custody under the reported anchor set and binding of the
witnessed journal to the selected tree. A successful history pass also
establishes that every release object at the supplied base remains byte- and
mode-identical. Without an independent policy pin, the producer can choose
the scope of these checks. The verdict leaves several questions open.

- Did the declared gates actually pass?
- Do the rules express the law correctly?
- Is this the latest release? Compare the head with an independent observation.
- Has the producer shown everyone the same history? Compare head digests with other observers.
- Do the files in a checkout match the verified tree?

Without an effective anchor pin, the verdict does not establish that the
auditor trusts the anchor set. The direct `verify_release_chain` API speaks
for a directory as this process read it once; its caller carries the
concurrent-writer residual. Commit-addressed callers use `run_verification`
or `verify_append_gate`.

## Install

Requires Python 3.11+, git 2.36.0 or later, and OpenSSL 3.0 or later as
`openssl` on the path. The reader uses `git cat-file --batch-command`;
`--verify-objects` additionally requires git 2.50.0 or later and a build
reporting `SHA1_DC`. That option runs bounded whole-store `fsck` and reports
its measurements; ordinary verification rehashes the objects it reads with
plain SHA-1. SHA-256 repositories and bare repositories are refused.

receipt requires a POSIX platform. Its guarded regular-file reader requires
`os.O_NOFOLLOW`, including when reading a private materialization or the append
gate's caller-owned trust directory. OpenSSL's RFC 3161 verification uses
`-no-CAstore`, and pinned-root certificate counting uses `storeutl`; the
preflight refuses LibreSSL and OpenSSL below 3.0. Install OpenSSL (for example
`brew install openssl`) and put its `openssl` first on the path.

Use a repository containing the candidate and, when supplied, the base commit.
Shallow clones cannot verify a base outside their boundary; this release
refuses every shallow repository with `shallow repositories are unsupported`,
including one whose requested commits are present. Use
`fetch-depth: 0` in GitHub Actions. LFS-tracked content roots are unsupported:
verification reads the pointer blob, whose digest will not match a journal
digest of the expanded content. Protected paths with transforming `filter`, `ident`, or
`working-tree-encoding` attributes refuse; `text` and `eol` are accepted, and
checkout fidelity is outside the verdict.

`ChainSpec.name_repertoire` and `CorpusSpec.name_repertoire` default to
`portable`: ASCII letters, digits, `.`, `_`, and `-`, at most 255 bytes per
component, no trailing period or Win32 device basename. A spec may declare `posix-bytes` for exact-byte names
outside the materialized paths; names quoted or folded must still be valid
UTF-8, and ASCII-fold-equal siblings refuse under both repertoires. Both spec
fields must agree. Private materialization always requires portable names,
even under `posix-bytes`, so that declaration can widen content names but cannot
widen materialized release, state, manifest, or anchor names.

The public `receipt verify` and append-gate entries retain their refusal when
`GIT_DIR`, `GIT_WORK_TREE`, `GIT_INDEX_FILE`, `GIT_OBJECT_DIRECTORY`, or
`GIT_ALTERNATE_OBJECT_DIRECTORIES` is set. The object reader separately freezes
its Git environment and explicitly selects the repository for its reads.

To install the published version from PyPI, run the following command.

```bash
uv pip install receipt
```

Or with pip:

```bash
pip install receipt
```

From a clone, for development:

```bash
uv venv && uv pip install -e ".[dev]"
uv run pytest
```

## Design principle

The consumer chooses the trust anchors. Auditors should keep an independent
copy of the reviewed policy digest and the last verified commit.

## The name

Software already uses the word in exactly this sense: an app-store receipt is a signed proof validated offline, without trusting the store that issued it. This package writes receipts for agent-produced records; `receipt verify` is what happens when someone asks to see them.

Releases through 0.1.2 shipped as `vidimus`; those remain on PyPI under the old name.

## License

MIT.
