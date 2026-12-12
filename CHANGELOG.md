# Changelog

Every entry says what changed and what an auditor can conclude from it that
they could not before. Refusals are named as refusals: a check added here is an
input the package used to accept, or accept for the wrong reason.

## 0.7.0 (unreleased)

### Deep JSON and non-UTF-8 spec comments get the package's refusal (#109)

Two refusals followed the interpreter rather than the input, so CPython 3.14
and 3.15 gave some inputs a different refusal from 3.11-3.13. Each is now
decided by the package, and CI tests 3.14 and 3.15 beside 3.11-3.13.

- Deep JSON. `json.loads` raises `RecursionError` at a depth the interpreter
  sets, and from 3.14 only where the thread's C stack runs out first: 3.14.7
  and 3.15.2 decode a 200,000-deep array in a thread with a 256 MB stack,
  where 3.13.9 raises, and the 3.15 CI runner decoded it in a test (#105).
  `receipt.corpus` journal rows, the append gate's base prefix manifest, and
  the `gh attestation verify` output `receipt.attest` logs an identity from
  are now read by `receipt._bounded_json`, as the gate's candidate manifest
  and rows, release-chain manifests and the TSA readers already were: at most
  128 nested containers and 4,300 digits in an integer literal, whatever the
  interpreter. Its pure-Python depth scan now runs only on text holding more
  than 128 brackets, so a journal or ledger row of ordinary shape skips it.
  - A journal row past either bound is refused with `journal row <n> cannot
    be decoded within the decoder's limits: <reason>`, the reason being the
    bound's own text, such as `JSON nesting exceeds 128 levels at char 128`
    or `JSON integer literal has 4301 digits, more than 4300`. The refusal
    used to end in the exception's name instead (`... within the
    interpreter's limits: RecursionError` or `ValueError`), and a row nested
    from 129 levels to the interpreter's limit was decoded and refused for
    its shape (`journal row <n> is not a JSON object`, an unknown kind, or
    keys that are not closed-world). No valid row nests deeper than two
    levels, so no journal that verified is refused.
  - Not changed: a row that also repeats a key can be refused as `journal
    row has duplicate key '<key>'` instead. A row nested up to the
    interpreter's limit gets that on every version; one nested past it gets
    the bound's refusal in the main thread and the duplicate key in a
    large-stack thread on 3.14 and 3.15. Both are refusals.
  - A base prefix manifest nested past 128 levels gets the existing `base
    <ref> immutable prefix manifest is not valid JSON`. New refusal: one
    shallower than the interpreter's limit was read, and when its three
    compared fields matched the candidate's the gate went on.
  - gh output nested past 128 levels is unreadable output, so the log line
    reads `<verified>`. Acceptance is still gh's exit status alone.
  - Not changed: the label naming a rewritten ledger row in a refusal is read
    with `json.loads`, deliberately, so a row nested past the running
    interpreter's stack can be labelled `(?)` on one version and by its id on
    another. The refusal itself does not change.
- Non-UTF-8 spec comments. Up to 3.13 the compiler skips comment bytes, so a
  spec whose only non-UTF-8 bytes were in comments compiled and `load_spec`
  refused it as `spec is not valid UTF-8: <path>`. Under a declaration that
  spells UTF-8 another way (`utf8`, `u8`, `UTF8` or `cp65001`) every compiler
  from 3.11 decoded the whole file instead and `load_spec` reported `spec
  module raised on load: <path>: 'utf-8' codec can't decode byte ...`; such a
  spec now gets `spec is not valid UTF-8: <path>` as well. From 3.14 the
  compiler refuses those bytes itself, and `load_spec` reported `spec module
  raised on load: <path>: Non-UTF-8 code starting with ...`. `load_spec` now
  decides that case before compiling anything: each non-UTF-8 byte stands in
  as a character the file does not otherwise hold, and if that text compiles
  under no codec declaration but UTF-8 with every such character in a comment,
  the spec is refused as `spec is not valid UTF-8: <path>`, on every
  interpreter and without executing it. A non-UTF-8 byte in code, a string or
  a docstring, or beside another syntax error or a codec declaration the
  compiler refuses, keeps the compiler's own refusal, whose words differ
  between 3.13 and 3.14 as before. A declared codec other than UTF-8 keeps
  `spec declares source encoding <codec>; ...`.
  - Declared codecs beside non-UTF-8 comments (#111). A non-UTF-8 byte
    in a comment above a Latin-1 declaration used to give `spec is not
    valid UTF-8: <path>` on CPython 3.11.15 and 3.13.9. On 3.14.7 and
    3.15.2 the refusal already named the codec. An auditor now sees
    `spec declares source encoding iso8859-1; ...` across 3.11 through
    3.15 for this layout and for the tested Latin-1 coding comment with
    such a byte. The tested second-line GBK and Shift-JIS declarations
    likewise give the declared codec, `gbk` or `shift_jis`, when the
    original bytes compile. All these inputs were already refused.
  - Not changed: a spec containing every character in U+E000-U+F8FF
    leaves no stand-in for the comment check. For the comment-only case
    with no declaration, CPython 3.11.15, 3.12.14 and 3.13.9 compile the
    bytes and `load_spec` reports `spec is not valid UTF-8: <path>`.
    On 3.14.7 the compiler refuses the bytes and `load_spec` reports
    `spec module raised on load: <path>: Non-UTF-8 code ...`.
    All of these are refusals before the spec executes.
- Tests. The journal decode tests now expect the bounds' text, add a row one
  level past the bound (which `json.loads` reads on every interpreter), and
  pin a row at the bound as decoded. New tests cover a base manifest at, one
  past and far past the bound; gh output at and one past it; and nine
  comment layouts under the running compiler and under a stand-in for the
  3.14 compiler, beside seven inputs that keep the compiler's refusal. The
  UTF-8 comment test no longer compiles its spec as it stands, which 3.14
  refuses, but with the comment's byte as UTF-8. The declared-codec tests
  compile the original comment-only headers and check the refusal before
  execution, including GBK and Shift-JIS sequences that byte substitution
  would break (#111).

### `AppendGateSpec` refuses a prefix schema pin that names no schema

An `AppendGateSpec` that constructs now names the prefix manifest schema it
accepts, and the append gate refuses at entry a spec whose pin names none. The
gate compares a ledger's prefix manifest `schemaVersion` with the spec's
`prefix_schema_version`, reading a missing `schemaVersion` as `None`, and
`AppendGateSpec` took any pin. Under a `None` pin, a manifest with no
`schemaVersion` passed that comparison, and under an empty pin, one with an
empty `schemaVersion` passed it.

- `AppendGateSpec` refuses a `prefix_schema_version` that is not a non-empty
  string at construction, with `AppendError` and the message
  `AppendGateSpec prefix_schema_version must be a string and non-empty`.
  Tests cover `None`, the empty string, bytes and an integer, and fail without
  the check.
- `verify_append_gate` and `verify_append_gate_verdict` make the same refusal,
  with the same message, before they read the candidate, for a spec that did
  not come through that constructor, as they already do for its release
  paths. Tests cover a `None` and an empty pin on a spec changed after
  construction and on a duck-typed spec, each beside a prefix manifest that
  pin would match, and fail without both the entry check and the one
  `check_prefix` makes (below).

### `check_prefix` refuses a prefix schema pin that names no schema

`check_prefix` now makes the gate's entry refusal itself, before it compares
a prefix manifest's `schemaVersion` with the spec's pin. The entry above
guarded the gate, but a caller can reach `check_prefix` without the gate, and
such a call with a spec that did not come through the `AppendGateSpec`
constructor still compared an unchecked pin: under a `None` pin, it accepted
a manifest with no `schemaVersion`.

- `check_prefix` refuses a `prefix_schema_version` that is not a non-empty
  string before it reads the manifest, with `AppendError` and the message
  `AppendGateSpec prefix_schema_version must be a string and non-empty`.
  Tests cover a `None`, an empty, an integer, a `str`-subclass and a `str`
  enumeration pin, each beside a zero-row manifest that pin would match, a
  bytes pin, and a `None` pin beside text that is not JSON, and fail without
  the check.
- New tests hold four behaviors of the entry above that no test held: the
  pin must be a `str` itself, so a `str` subclass or a `str` enumeration
  member equal to a valid pin refuses at construction and at the gate's
  entry; the gate's entry refuses bytes and integer pins, as the constructor
  does; the gate's entry refuses before it reads the candidate, with and
  without a base, so the pin's refusal comes first even for a commit the
  repository does not hold; and against a base, the gate's entry refuses the
  pin of a gate-only proposal, which returns before `check_prefix`, so the
  entry's check is the only one on that route.

### `ChainSpec` refuses a manifest schema pin that names no schema

A `ChainSpec` that constructs now names the manifest schema it accepts.
`validate_manifest_schema` accepts a manifest whose `schemaVersion` equals the
spec's pin. `ChainSpec` took any pin, so an empty pin passed manifests with an
empty `schemaVersion`, and a `None` pin passed manifests with a null one.
`CorpusSpec` already refused an empty schema.

- `ChainSpec` refuses a `schema_version` that is not a non-empty string at
  construction: `ChainSpec schema_version must be a string and non-empty`.
  Tests cover `None`, the empty string, bytes and an integer, and fail without
  the check.

### `receipt verify` documents its exit statuses, and an unresolvable `--base-ref` exits 2 (#36)

From the exit status alone, a CI job can now tell a history the comparison
refused, status 1, from a `--base-ref` it could not compare, status 2. Before,
we documented the three statuses nowhere user-facing, and such a base exited 1
with `release history is not immutable: cannot resolve commit '...'`, a message
no reader could tell from a history the comparison found changed. Status 2 does
not clear the history: after a force-push drops the recorded base, a full clone
that does not hold that commit cannot resolve it either, so a base the job
cannot fetch may mean someone rewrote the history. A clone that still holds the
old commit resolves it, and the history pass refuses it as a non-ancestor with
status 1.

- `receipt verify --help` now ends with an exit-status list, followed by a
  note that the command executes the spec, and the README has an "Exit status"
  section with the same list: 0 PASS, 1 FAIL (verification ran and refused, or
  could not finish), 2 USAGE (the command refused before any pass ran, so it
  verified nothing). Both name the paths that take each status. Tests read both
  lists back, compare their labels with `EXIT_OK`, `EXIT_FAIL` and `EXIT_USAGE`,
  and require each list to name each tested path under the status it takes.
- A `--base-ref` that does not resolve to a commit refuses with status 2:
  `--base-ref did not resolve to a commit: <the ref, quoted>; no history was
  compared. Check the ref, fetch the base and run again: a base that cannot be
  fetched may mean the history that held it was rewritten`. That includes the
  empty ref an unset CI variable expands to. With `--json` the command prints
  the abort object every other status-2 path prints, with
  `"stage": "base-ref"`. A base that resolves but is not an ancestor of the
  commit, and a release object changed or deleted since the base, still fail
  the history pass with status 1. `run_verification` still returns the
  failed history pass, and records in a private field that the base never
  resolved; the command reads that field.
- Other runs that compare nothing keep status 1, as custody failures named in
  the verdict, and the lists say so: a shallow clone (`actions/checkout` makes
  one by default, and the reader refuses it before it reads the base), a
  `--commit` the clone does not hold, a `--root` that is not a repository's top
  level, and a redirecting `GIT_*` variable. We left them there, since moving
  them would change the contract again.
- `--help` now says the command executes the spec. The `--spec` help calls it a
  Python module this command executes in its own process, and the epilog
  repeats the trust direction the README and the API reference already state.
  The README gains a "What `--spec` is" section.
- `--expect-spec-sha256` has existed since `076f27c`. `--help` now documents
  its pre-execution refusal, and a test shows it runs before the spec's code:
  a spec with a side effect leaves none behind
  under a mismatched pin.

**Compatibility:** one exit status moves. A `--base-ref` that does not
resolve now exits 2 instead of 1, and with `--json` prints the abort object
(`stage`, `failure`, `passesCompleted: []`) instead of a full verdict with a
failed history pass. A caller that fails on any nonzero status sees no
change. A caller that branches on the status now routes a base ref that
does not resolve to its status-2 branch, beside the spec, root and argument
refusals that already exit 2. If that branch means "fix the invocation",
remember that a base that does not resolve can also mean the history that
held it is gone: after a force-push drops the recorded base, a full clone that
does not hold it cannot resolve it. A base missing from a shallow clone does
not reach that branch: the reader refuses every shallow clone first, a
custody failure with status 1, as before. A caller that parsed the history
failure text for `cannot resolve commit`, or for the reader's refusal of an
empty revision, should read status 2 and `"stage": "base-ref"` instead. A
caller that read `commit`, `tree`, `root` or `spec` from the JSON of such a
run no longer gets them: the abort object carries none of them.

### `receipt.tsa` states what the pending-class election settles (#50)

The docstrings correct claims that overstated the election, and tests pin the
behavior; the package behaves as before. An auditor can now read in
`receipt.tsa`'s own reference that the election, in picking one supplemental
candidate for each pending-only class, settles which occurrence answers for the
class, not which of its keys a token showed. The reference also says what
bounds the gap.

- The module docstring said the election picks the newest occurrence
  "because that is the anchor a witness will answer for once the transition
  activates". For a v2 witness, only that occurrence can answer, since a v2
  witness must name the newest active bundle; if that bundle drops the class,
  none can. A legacy witness, with no transition pending, may name any active
  single-anchor bundle, but only while `legacy_witness_bundle_id` names the
  newest active bundle and that bundle configures a single anchor. So it can
  answer under an occurrence the election passed over. The docstring now says
  so.
- `TsaSpec` said a signer that a new bundle replaces stops vouching for new
  records once that bundle activates. The package enforces that rule by
  requiring a v2-schema witness to name the newest active bundle, and the
  docstring now names the legacy schema's exception. A test shows that
  exception without any pending class.
- The module docstring counts among its refusals "a pending bundle anchor
  reusing an active anchor ID under a different code-pinned root", and says
  such an anchor "must carry a supplemental outcome". Where no active
  authority holds the anchor's keys, the anchor belongs to a pending-only
  class, and the class's newest occurrence carries that outcome. When a later
  bundle of the same transition files the class under another name, the newer
  name carries it and the reused-ID anchor activates on it. If a producer also
  offers an outcome for the reused ID, the package refuses it as not
  introduced. (An anchor whose keys make it an active authority under a new
  name needs no outcome, as before.) The docstring now says so, and tests pin
  both version orders.
- The docstring of `_supplemental_candidates` states the property and walks
  through the two shapes from #50, `[C{S3}@v2, D{S3,S4}@v3, E{S3}@v4]` and
  `[C{S3}@v2, C{S4}@v3]`. The occurrence the election picks need not allow
  every key the others declare, and the occurrences it passes over activate
  all the same. `_load_trust_bundle` bounds that gap: it refuses any bundle in
  which an anchor's allowed signers differ from the identity the consumer's
  spec pins, so no key the consumer did not pin can activate this way.
- The docstring also records why the election doesn't take one candidate per
  distinct key set. Any one allowed signer, or an unavailable declaration,
  satisfies an outcome, so with one candidate per key set the outcomes still
  wouldn't show every key. Under that rule, the package would again count one
  authority twice, and a producer that renames and rotates in one transition
  would owe one extra outcome for each further key set. Where the two rules
  differ, no witness satisfies both.
- The same docstring gave "already active, so it has nothing new to prove" as
  the reason `_supplemental_candidates` skips an anchor. That holds for the
  authority, not its keys: an active class that rotates to a key no anchor
  held before contributes no candidate either, and `_load_trust_bundle` bounds
  that gap the same way. The docstring now says so.
- Tests pin both shapes with real tokens and, after activation, what can
  reach an occurrence the election passed over. A Hypothesis property checks
  the election against an independent oracle for every shape the classifier
  admits. Each class nothing trusts yet contributes its newest occurrence and
  no other, with that occurrence's own bundle and anchor, in any update order
  and across version numbers of two digits. The property asks the classifier,
  not the election, which shapes to admit. The election may refuse only with
  the classifier's own refusal, so an election that wrongly refuses a shape
  the classifier admits fails the property. A separate test requires the
  classifier to admit both shapes.

### The append gate protects a manifest directory outside the release root (#87)

An auditor can now conclude that an append-gate verdict speaks for the
manifests, producer signatures and receipts of a chain whose spec keeps them
outside `release_root_relative`. `ChainSpec` accepts that layout, and the
history pass has compared it since 0.6.3, but the gate protected only the
release root.

- A gate-only proposal that changes the outside manifest directory, anything
  under it, or one of its proper ancestors is refused with `gate-only
  proposal changes unclassified release path(s): [...]` when neither
  configured surface names the path. Before, it passed as gate-only and
  listed the change under `unclassified changes`. The gate-only route runs no
  history check, so an existing manifest, signature or receipt could be
  rewritten or deleted under cover of a gate change. The ledger-state
  refusal, the attribute screen and the tree screens still run first.
- A data proposal reads the base chain, and the release objects it adds,
  from the outside directory. Before, the gate looked for the base chain only
  among release-root entries, so an initialized outside chain read as
  pre-genesis and its custody was never verified. Its next release, and a
  genesis release written there, were refused with `release proposal must
  add exactly one manifest for index 0; found []`. The base is now verified
  as the existing chain, and an invalid base is refused with `base release
  chain is invalid: ...`.
- Whether the base has a chain is read from the outside directory itself, as
  the push path already decided, and not from `release_manifest_prefix`,
  which nothing checks against that directory. So one more input is newly
  refused: an ordinary append over a base whose
  outside directory holds anything that is not a valid chain, such as a
  `.gitkeep`. It is refused with `base release chain is invalid: unknown file
  in closed release manifest directory: .gitkeep`, as in-root and on the push
  path. Before, it was accepted as pre-genesis. The new release itself is
  still found by `release_manifest_prefix`, so a prefix that does not spell
  the manifest directory refuses every release proposal.
- A pre-genesis data proposal that adds files to the outside directory but no
  manifest is refused with `legacy pre-genesis proposal must not change
  releases/; ...`, as the same files under the release root always were.
  Before, it was accepted. One that adds a manifest without the rest of its
  release was refused before and still is, now by the triple rule.
- Nothing changes for a manifest directory at or under the release root. A
  property test checks the protection rule against the old one, path for
  path, and the gate reads no extra tree listing for that layout.
- The layout is protected rather than refused at spec load because it was
  already a working chain where no base is named: `verify_append_gate`
  without `base_ref` verifies it. A refusal would have turned that verdict
  into a configuration error.
- `AppendGateSpec` now documents the contract, and says to keep the manifest
  directory off `gate_surface` in either layout. A gate-only proposal skips
  every history and chain check. So with a gate surface over the manifests,
  a proposal that leaves the ledger alone can add or change release objects
  unchecked, a whole release included, while a release that appends to the
  ledger is refused. Nothing in this entry changes that; tests pin it.

### One protected-tree policy (M1 of #62; #64 to #71)

An auditor can now conclude that the protected-tree screens every pass applies
are one decision procedure, not five. Before, `verify.py`, `release_chain.py`,
`append_gate.py`, `corpus.py` and `snapshot.py` each carried their own
decisions over names, aliases, modes and ancestors (attribute matching lived in
`snapshot.py` alone), and the twelve places where those decisions disagreed
(D1 to D12 in the design record) were observable as differences in which pass
refused, with which words, in what order, and with what public admission work.
Those duplicate decisions are gone. Every pass compiles a plan, evaluates it
through `receipt.protected_tree` at the barrier it always used, and renders
through its own words and exception classes.

- Every refusal text, phase and public work counter is the same, input for
  input. Each census refusal is a full-string golden captured from a run; the
  twelve disagreements are permanent raw-index fixtures asserting each site's
  current text; the same-stage two-way swap and the D12 charge example are
  fixtures too. Those files entered with #65 and are byte-identical through
  #71. The 108 differential cases (two legs, zero skips) passed at the merged
  head of every pull request from #65 on; Chronicle's byte-transparency and
  isolation suites (52 cases, run against a wheel built from the head and
  installed in a copy of the shim with its pin refreshed to the candidate
  version) passed at every head from #66 on; the thesis and axiom-encode
  signing suites, run the same way at their mains, passed at #70 and #71.
  The commands and results are recorded on each pull request.
- One policy is not one universal verdict. Each pass keeps its obligations,
  its scope, its order and its renderer: a case-fold collision still refuses
  in custody under the five pinned chain paths and their ancestors, and in
  binding elsewhere, with each pass's own text.
- Attribute evaluation is one fixed, versioned policy (item 2 of #62 landed
  here): exact and ASCII-folded readings computed independently, a transform
  under either refused, committed sources only, no repository setting as
  input. Repeated evaluation follows the compatibility charge schedule, so
  public work counters land where 0.6 left them: a repeated
  `protected.txt -filter` line still reaches 28 then 56 matching steps and
  refuses at a ceiling of 40 with the counter at 40.
- A public `verify_corpus_binding` patched at any time governs the binding
  pass, including a patch installed before `receipt.verify` is imported: the
  composed command shares its evaluator with corpus only while its bound name
  is corpus's original definition. A `TreeSnapshot` subclass selected through
  the inherited public API binds through the shared mapping decisions and
  never receives a policy view or a certified selection. Both contracts are
  pinned by tests.
- Consumers keep every old name and module path; nothing was retired. Retiring
  the forwarding names needs a separately agreed compatibility policy.
- Design record: `docs/design/0.7-m1-protected-tree-policy.md`, with the two
  review rounds beside it.

### Witness refusals: bounded cost, and named errors for caller mistakes (#89, #90)

The verifier accepts no input it refused before. What changes is what a
refusal costs, which exception reports a caller's mistake, and one narrowing
for callers that pass a non-mapping object, described below.

- The verifier refuses a witness `tokenPath` whose path under the records
  root is 4,096 bytes or longer before it resolves any path. No supported
  platform can open such a pathname whole, so the verifier never read one.
  Before, the refusal cost time quadratic in the component count (#89
  measured 46 s at 100,000 components), and on Python 3.11 to 3.13 it then
  raised `OSError` instead of refusing. It now gives the refusal a missing
  token always had: `witness token is missing for <record>: <path>`. The
  bound measures the path the spelling names, so the verifier still reads a
  long spelling of a short path (`records/./././...`). The pinned-root and
  trust-bundle loads apply the same bound and keep their own "missing"
  wording.
- A token path with one component longer than NAME_MAX gets that refusal too,
  instead of `OSError` from `Path.is_file`.
- The symlink walk over a path's components resolves each prefix once,
  instead of resolving every parent from scratch. Between depths 100 and 400
  the old walk's `stat`/`lstat` calls grew 14-fold; the new walk's grow
  linearly, and a test holds them to at most 5-fold. A differential property
  checks that the walk returns exactly what the old walk returned.
- `verify_timestamp_token`, `verify_witness(trusted_bundles=...)`,
  `verify_witness(transition_bundle_updates=...)`,
  `verify_witness_step(prior_pending_updates=...)` and
  `preferred_active_trust_bundle` refuse malformed caller arguments with
  `TsaError` instead of `KeyError`, `TypeError`, `AttributeError` or
  `ValueError`. Each check sits where main raised. The verifier checks every
  `trusted_bundles` value before it loads any of them; it checks pending
  updates only after it has loaded every active bundle, and it checks each
  pending update's `path` in sorted order, after it has processed the updates
  before it. New refusal texts:
  `timestamp token bundle reference is not an object`,
  `timestamp token bundle reference lacks <key>`,
  `timestamp token bundle reference path is too large to compare`,
  `timestamp token claim is not an object`,
  `trusted TSA bundle <path> is not a bundle reference`,
  `trusted TSA bundle is not a bundle reference: <value>` (a value that is
  not a mapping; a mapping without `path` keeps main's
  `TSA trust bundle path is not immutable/versioned: None`),
  `trusted TSA bundle path is too large to compare`,
  `pending TSA bundle update is not a bundle reference: <value>`,
  `pending TSA bundle update path is too large to compare`,
  `newest active TSA trust bundle is not a bundle reference: <value>` and
  `newest active TSA trust bundle reference lacks <key>`. Where an existing
  message names a caller value too large for `str()`, it shows
  `<int too large to display>`. Bundle versions of any length now order
  numerically, without `int()`. So a `trusted_bundles` key with a
  5,000-digit version, which raised `ValueError`, now gets the verdict main
  gives the same entries under a representable version: acceptance where
  main accepts that shape.
- `verify_timestamp_token` now requires its bundle reference and claim to be
  `collections.abc.Mapping` objects, and so does `_bundle_for_claim` for each
  `trusted_bundles` value a witness selects. Main read them with `[...]` and
  `.get`, so it accepted a non-mapping object that answered those calls; the
  verifier now refuses one (`timestamp token bundle reference is not an
  object`, `timestamp token claim is not an object`, `trusted TSA bundle
  <path> is not a bundle reference`). The signatures declare mappings, and no
  caller in this repository passes anything else.
- `-attime` is genTime floored to whole seconds, in the TSA verifier and the
  release-chain verifier. `int(gen_time.timestamp())` truncated toward zero
  and rounded through a float, so it was one second late before 1970
  (`19691231235959.5Z` gave 0, not -1) and at the top of the range
  (`99991231235958.999999Z` gave 253402300799, not 253402300798).

## 0.6.3 (unreleased)

Eight corrections to inputs 0.6.2 and 0.6.1 accepted into a verdict that
said more than was checked. Seven add verification refusals; the
OpenSSL-fallback fix also stops refusing a valid signature, and stops crashing,
when the configured key name collides with the fallback's own files or has a
directory component. One changes an API default, so a caller that points
the append gate at fixture authorities has one keyword to add.

- Revisions are resolved with Git's commit-graph disabled. The commit-graph
  is a local cache no object hash covers; when it disagreed with the commit
  objects it decided which commit a parent-relative revision such as
  `<oid>~1` named, so a history pass could compare against a base the
  commits never named. An auditor can now conclude that `~` and `^` follow
  the parents written in the commit objects, as grafts are refused for.
- The corpus binding refuses a symlink under a content root whatever its
  name; a suffixless link uses `content root contains a symlink: '<path>'`.
  A link without a pinned suffix was skipped as not content, although a
  checkout resolves it to files no journal row binds, or keeps a tombstoned
  path readable. An auditor can now conclude that the authenticated tree
  contains no link beneath a content root. A gitlink, a suffix-bearing link
  and an 8.3-alias name keep their refusals. Existing binding checks run before the new
  suffixless-symlink screen; that screen still precedes the composed
  verification's required-gate declarations.
- The history pass also compares the manifest directory when the spec keeps
  it outside `release_root_relative`, a layout `ChainSpec` accepts. Before,
  `--base-ref` compared no manifest, signature or receipt in that layout, and
  a rewritten, re-signed, re-witnessed history passed it. For manifests under
  the release root nothing changes; the returned new files still speak for
  the release root, so the append gate only gains refusals. Existing
  release-root history errors keep priority; new outside-manifest history
  errors precede later chain verification and can replace its first refusal.
- `load_spec` refuses a PEP 263 declaration of any source encoding other than
  UTF-8, with `spec declares source encoding <codec>; a spec must be UTF-8 so
  it executes as the text a reviewer reads: <path>`, and executes the program
  the UTF-8 text compiles to, refusing bytes that are not valid UTF-8 with
  `spec is not valid UTF-8: <path>` and refusing a differing byte/text program
  with `spec does not compile to the program its UTF-8 text reads as; a source
  encoding declaration changed it: <path>`. The two
  compilations are compared at marshal format 2, so object sharing and
  interning cannot refuse an identical program. A pinned spec's bytes could otherwise run code its reviewer never
  read. Byte-compilation errors keep their texts and run first. The encoding
  refusal precedes module execution (including its exceptions), missing-SPEC
  and wrong-SPEC-type refusals, so unsafe source never runs to recover a
  later diagnostic.
- `verify_append_gate` and `verify_append_gate_verdict` apply the spec's pins
  to anchors read from `release_anchor_dir`. Naming that directory used to
  turn off every pin (producer SPKI, anchor PEM digest, policy OID, and the
  responder certificate and SPKI pairs, `additional_signers` included), so
  the 0.6.2 claim about certificate-and-key pairs did not hold in that mode.
  A caller whose anchor directory holds authorities of its own, such as a
  test fixture, now says `enforce_production_pins=False`, which is refused
  without `release_anchor_dir` and for anything but a bool. Named directories
  must be nonempty paths and are normalized to plain `pathlib.Path`; a path
  subclass's truth value cannot select the trusted-root anchors instead.
  **Compatibility:**
  such a caller refuses with the first pin its fixture fails until it adds
  the keyword. Each newly enforced pin keeps its existing verification
  position: producer SPKI before cryptographic signature verification,
  anchor PEM before receipt inspection, policy OID before receipt trust
  verification, and responder certificate/SPKI before later time and state
  checks. Combined invalid inputs can now report a pin refusal first.
- When ledger checks run, the append gate refuses a carriage return anywhere
  in the ledger, with
  `ledger line <n> contains a carriage return; a JSONL row ends with exactly
  one LF, the framing the release chain verifies`. The gate split rows on CR
  as well as LF while the release chain frames by LF alone, so one accepted
  verdict could count rows differently from the manifest it witnessed.
  Existing chain and binding checks run first, including the release chain's
  exact CRLF-row refusal.
- `KeyringSpec` freezes `keys` and `legacy_keys` into tuples and requires
  exact `KeySpec` entries, and `verify_threshold` and `verify_any_generation`
  accept exactly a `KeyringSpec` and re-run its checks. A list mutated after
  construction, a subclass with its own `__post_init__`, a stand-in object,
  or `object.__setattr__` could otherwise put a count of zero, NaN or
  duplicated signers into a threshold. Both verifiers read each key field once
  into a private snapshot, then validate those copies as exact `str` values
  against `KeySpec`'s constructor rules and uniqueness checks. Presented
  mappings are copied once with exact string IDs and the required exact value
  types, and verification uses only those copies. Nonbytes signatures remain
  failed slots; public-key type refusals keep their sorted material-check order.
  Once these snapshots have
  been validated, callbacks that use only the ordinary behaviour of the
  objects the caller passed in cannot change the verdict. Code that reaches
  interpreter internals is outside this guarantee: inspecting the verifier's
  frames or the garbage collector, patching receipt's classes, functions or
  builtins, or writing memory directly (for example with ctypes). A mutable
  string subclass installed through `object.__setattr__` is refused rather
  than shared with the caller; it cannot turn one signature into two counted
  identities or change a checked fingerprint through a mapping callback.
  An auditor can now conclude, as 0.6.1 said, that verification uses a real
  signature count. A keyring built from lists still constructs, now hashable. Scalar
  threshold checks keep their constructor precedence, as do duplicate IDs
  and fingerprints among constructor-valid exact `KeySpec` entries. New
  iterable and exact-entry checks can replace count or duplicate refusals
  when a generation or entry is unusable, including a `KeySpec` subclass with
  a duplicate ID or fingerprint. All entry types are checked before any
  field; all exact field types are checked before their
  constructor rules and uniqueness. The new field-type refusal is
  `keyring <field> must be a str; found=<type>` for `key_id`, `fingerprint`
  and `scheme`. Constructor revalidation also retains
  `unsupported key fingerprint scheme: <repr>` and
  `key fingerprint for '<id>' must be 64 lowercase hex characters: <repr>`.
  At verification, outer-ring type, tuple, count, entry, field and uniqueness
  checks precede key-policy, public-key normalization, fingerprint,
  duplicate-material and signature threshold refusals.
  `verify_any_generation` also runs these checks before its threshold-1,
  payload/domain, legacy-switch, presented-ID, signature-size,
  missing-material and no-generation-verifies refusals.
- The OpenSSL fallback (no `cryptography`) writes the public key to a fixed
  private file name. The name used to come from the configured key
  filename, so a configured name could replace the payload or signature
  file, or, from the release chain, write to the consumer's anchor or crash
  with a raw `OSError`. The configured name now decides nothing but
  diagnostics.

Each change has a regression test that fails on the commit before it.
Existing refusal precedence is preserved where the checks can safely run
first. The exceptions are non-UTF-8 spec validation before execution and SPEC
validation, suffixless content symlinks before composed gate declarations,
newly enforced pins before downstream release checks, and malformed-keyring
checks before the signing families named above, including exact constituent
field checks before constructor-value and duplicate refusals, plus
outside-manifest history checks before later chain verification. Tests pin
those intended first refusals; already-invalid inputs in these families can
change text.
Invalid UTF-8 bytes now say `spec is not valid UTF-8: <path>` instead of
blaming a source encoding declaration that need not exist; the distinct
declaration-driven program-mismatch refusal is preserved.

Corrections from a full review of the 0.6.1 code, present in 0.6.1 and 0.6.2
alike. Several are refusals of inputs those releases accepted; a few are inputs
they refused for a reason that was not true.

Claims corrected, with no change in behavior:

- Without `--expect-spec-sha256`, the spec is the producer's code running in
  the verifier's own process, and it can change what `receipt verify` prints
  and the exit status. The README ("Using it", "What this verdict speaks
  for"), the option's help text, the unpinned text verdict, and the JSON
  `scope.notEstablished` list now say the verdict is only as good as the spec
  the producer committed. The existing "spec's code was trusted" line and
  entry are kept; the JSON list gains one entry.
- `receipt.canonical`'s "one byte stream per value" covers values as
  `json.loads` returns them, with finite floats and integers that convert to
  finite ECMAScript Numbers; decoding `1e400` alone does not meet that range.
  `canonical.py` stays byte-identical to its pinned
  upstream source, so subclasses, explicit surrogate pairs and nesting past
  the recursion limit behave as they do upstream; the README says so.
- Retired keys verify when the caller says the material is history
  (`allow_legacy=True`), which `verify_any_generation` takes as its default;
  the README had said they verify "immutable history only".
- Docstrings: a new authority's supplemental outcome may be declared
  unavailable (the ported rule, unchanged); `eol=crlf` does transform checkout
  bytes (accepted as a stated residual); a journal of gate rows alone is a
  closed world of zero content files (the "genesis must bind content" branch
  never ran and is removed); a case-only rename cannot be journalled, because
  only an exact-spelling row lifts a tombstone.

New refusals, each of an input 0.6.1 accepted or crashed on:

- `receipt.tsa`: a verification time that is not a `datetime`, one without
  a UTC offset (`astimezone` read it as local time, so the verdict followed
  the process's time zone), one whose UTC instant falls outside years 1 to
  9999 (was `OverflowError`), or one whose `tzinfo` gives an offset
  `datetime` rejects, a day or more or not a `timedelta` (was `ValueError`
  or `TypeError`). For a time that is not a `datetime`, 0.6.1's
  `verify_witness`, `verify_witness_step` and `verify_timestamp_token` used
  the current time if Python treats it as false (`0`, `""`, `False`, `[]`),
  used what its `astimezone` method returned if it had one (an
  `arrow.Arrow`, or an object that claims through `__class__` to be a
  `datetime`), and otherwise raised `AttributeError`. On a witness with no
  token to check, 0.6.1 returned its verdict for each of these times.
  Called directly, `validate_token_time` refuses the same times as `now`
  (0.6.1 used what an `astimezone` method returned and otherwise raised
  `AttributeError`), and holds the genTime to the same rules (0.6.1
  accepted a genTime that compares with a `datetime`, such as an
  `arrow.Arrow`, and otherwise raised `TypeError`, `OverflowError` or
  `ValueError`, except where an earlier check already refused the record
  for another reason). Each check reads a time's UTC offset once, so a
  `tzinfo` whose answer changes between calls cannot
  make it read the time as the process's local time. A bare record
  filename with no `records=` refuses (was `IndexError`). The duplicate
  token-path rule keys on Unicode's canonical caseless match, so eleven
  spellings APFS stores as one entry are one path to it, as every spelling
  the old key joined still is.
- `receipt.release_chain`: the same verification times, passed as `now` to
  `verify_receipt`, `verify_release_receipts` or `verify_release_chain`.
  0.6.1 read a naive `now` as local time, so the same chain and the same
  naive `now` verified under `TZ=UTC` and `TZ=America/Los_Angeles` and
  failed as postdating the verifier time under `TZ=Asia/Tokyo`. An
  out-of-range `now` raised `OverflowError`, and a rejected offset
  `ValueError` or `TypeError`. For a `now` that is not a `datetime`, 0.6.1
  used the current time if Python treats it as false (`0`, `""`, `False`,
  `[]`), used what its `astimezone` method returned if it had one, and
  otherwise raised `AttributeError`, so a falsy `now` or an `arrow.Arrow`
  set to the current time verified the chain.
  Each entry reads `now` as `receipt.tsa` reads its
  verification time, before it reads a file or runs OpenSSL, and names why
  it refuses. With no release and `require_chain=False`, 0.6.1's
  `verify_release_chain` returned a verdict with no releases whatever `now`
  was; it now refuses an unusable `now` there too.
- `receipt.snapshot`: in the ASCII-folded attribute reading, the attributes
  file is the entry whose name folds to `.gitattributes` (a case-insensitive
  checkout applies `.GITATTRIBUTES`), and two such entries in one directory
  refuse; repository configuration is re-audited before every Git child an
  entered snapshot starts, not only at close; an unencodable revision, an
  argument over the kernel's limit, a symlink-loop root and an unusable
  materialization destination refuse as `SnapshotError`.
- `receipt.corpus`: a journal row `json.loads` cannot decode (an integer over
  the digit limit, nesting past the decoder's stack) and malformed
  `CorpusSpec` set members or API arguments refuse as `CorpusError`.
- `receipt.verify` and `receipt verify`: a close-time repository re-audit
  failure invalidates every tree-derived pass, including when binding or
  declaration has already raised, so a FAIL leaves no affected claim
  established and reports the close failure; formatting a caught exception
  can no longer raise, so a spec
  whose exception's `__str__` exits cannot end the command with status 0.
- `receipt.append_gate`: rows after the frozen prefix must carry a string
  `source_record_id` and `supersedes`, a numeric (not boolean) `value`, an
  ASCII `YYYY-MM-DD` `observed_at` naming a real day, and no repeated JSON
  key; the frozen prefix manifest is compared as JSON values (`true` and `1.0`
  are not `1`) and `prefixLineCount` must be a JSON integer; a gate-only
  proposal that changes the ledger, its prefix manifest or their ancestors
  refuses whatever the spec's surfaces classify; row text quoted in a refusal has unprintable
  characters escaped (printable text, and every refusal the differential
  harness binds, is unchanged).
- `receipt.attest`: `AttestSpec` text fields and workflows must be exactly
  `str`.
- `receipt.sign`: `KeySpec` requires a `str` key_id and a fingerprint of 64
  lowercase hex characters; presented key ids must be `str`; without
  `cryptography`, the OpenSSL fallback refuses a key that is not an Ed25519
  PEM public key (a DER SPKI, a private key, a P-224 key), as the primary path
  does; `read_producer_public_key` reads only inside the anchor directory,
  without following links; a bytes-subclass signature's refusal names its
  type rather than its length.
- `receipt._names`: a portable component is at most 255 bytes, and pinned
  suffixes must be exactly `str`.

Inputs that now verify, each refused in 0.6.1 for a reason that was not true:

- A repository root spelled in another case on a case-insensitive volume, or
  whose name holds a Unicode line separator.
- An ancestry through a commit whose root tree uses a legacy mode Git accepts:
  walked root trees are rehashed and type-bound without the content grammar,
  and no longer held in memory for the snapshot's lifetime.
- A spec that defines a dataclass or pickles its own objects: the spec is
  compiled without the loader's `__future__` flags and executed as a module
  registered in `sys.modules`. On Python 3.11 to 3.13 a spec's module-level
  annotations are therefore evaluated, as they are when the file runs.

Without `cryptography`, the OpenSSL fallback verifies a signature over the
empty message only where the installed OpenSSL decides one. After the key
and pin checks, it runs `pkeyutl` on RFC 8032's empty-message test vector,
and goes on to the caller's signature only if OpenSSL accepts the vector's
signature and refuses it with one bit flipped. OpenSSL 4.1 passes, so a
valid signature over the empty message verifies there, as in 0.6.1 and
0.6.2. OpenSSL 3.6 fails `pkeyutl` on every empty message, so 0.6.1 and
0.6.2 refused every such signature, valid or not, as a failed signature;
the fallback now refuses it and names why: this OpenSSL does not verify a
signature over the empty message. With `cryptography`, a valid signature
over the empty message verifies.

`verify_commit` logs the certificate's `subjectAlternativeName` that gh
enforced, even if the caller's `buildConfigURI` is also allowlisted, and
reads output it cannot parse as naming
no identity; acceptance is gh's exit status, as before.

Two refusals, each an input 0.6.2 and 0.6.1 accepted into a verdict about
something other than what it named. Both are the high findings of the full
review of 0.6.2, and both were already present in 0.6.1.

- `receipt verify` without `--root` finds the repository from the spec's path
  as the auditor named it, not from its resolution, and refuses when a symlink
  lies between the spec and the nearest directory above it holding `.git`,
  that directory included: `the spec's path crosses a symlink at or below its
  repository top level, so the repository to verify is ambiguous; supply
  --root: <path>`. 0.6.2 and 0.6.1 resolved the path first, so a directory
  committed as a symlink beside the spec could move the walk into another
  repository, and the command then verified that repository's commit and
  tree, exiting 0, while the clone's own rule files went unchecked. Pinning
  the spec and the anchor set did not catch it, because the other repository
  can carry the same spec and anchors. It also refuses when the spec path,
  resolved, is not the file the walk names below that top level, which a `..`
  after a link in the supplied path can cause: `the spec's path resolves to a
  file other than the one it names below its repository top level; supply
  --root: <path>`. An auditor can now conclude that a PASS without `--root` is
  about the repository the named spec lies in, with that spec loaded. `--root`
  is unchanged, and so is every run whose spec path crosses no symlink at or
  below the top level; links above the top level are not examined, but a
  checkout named through a link to its top level itself now refuses and needs
  `--root`. `tests/test_cli.py` checks the walk exhaustively over 512 layouts
  (three directories between a base and the spec, each real or a link and
  each holding `.git` or not; the base holding `.git` or not and named
  directly or through a link; the link targets inside a repository or not):
  the refusal is exact, a returned top level contains the spec at the path
  named, and where nothing refuses the result resolves to the earlier walk's.
  The earlier walk, the same in 0.6.2 and 0.6.1, named a repository other than
  the named spec's in 140 of them.
- `receipt.attest` sweeps the whole history of the repository it is given.
  `enforcement_epoch`, `records_commits` and `commit_in_scope` refuse a
  shallow repository with `shallow repositories are unsupported` and one with
  a graft file with `repository grafts are unsupported`; every git command
  runs with `--no-replace-objects` and `core.commitGraph=false` and with every
  inherited `GIT_*` variable dropped; and revisions are passed after
  `--end-of-options`. In 0.6.2 and 0.6.1 a shallow clone, the GitHub Actions
  checkout default, made its boundary the enforcement epoch, so an unattested
  protected-tree commit at a depth-1 clone's tip was exempt and the sweep
  accepted it. A replace ref, an inherited `GIT_DIR`, `GIT_GRAFT_FILE` or
  `GIT_REPLACE_REF_BASE`, an altered commit-graph file (a cache git reads
  parents and trees from without checking them against the commits), or a
  range git read as an option could likewise keep commits out of the sweep.
  An auditor can now conclude that an accepted sweep saw every protected-tree
  commit after the epoch in the named repository's own history. The 0.5.2
  note that `receipt.attest` "runs its own git commands under the ambient
  environment and is neither guarded nor claimed to be" no longer holds; it
  drops the variables rather than refusing them, because it reads the
  repository only through git, so a drop leaves one subject. Configuration
  files are still read where git finds them. The pinned upstream verifier
  accepts the shallow clone; `tests/test_attest_equivalence.py` records that
  divergence against the oracle, and `tests/test_attest.py` pins the rest and
  checks the sweep exhaustively over 64 combinations (two histories, every
  subset of four inherited variables that can move a git read, and a replace
  ref present or absent): the epoch and the commits in scope are the
  reference's in every one.

Corrections to code shipped in 0.6.1 and 0.6.2. One fixes a wrongful refusal
of genuine tokens. Others replace interpreter exceptions (`ValueError`,
`OverflowError`, `RecursionError`, `AttributeError`, `TypeError`, ...) with the
module's own refusal, or avoid repeated copying before a refusal. Changes for
inputs that did not crash before include corrected fractional instant text,
refusal of genTimes with nonzero digits past the sixth fractional digit, and
refusal of JSON nested more than 128 deep, including JSON 0.6.1 accepted.
The properties sample typed parser and time-check inputs: bytes, strings,
dictionary payloads, aware datetimes, tzinfos whose answers change between
calls or that `datetime` rejects, and integer allowances. They do not
establish totality for arbitrary public helper arguments.

- A timestamp token whose genTime carries fractional seconds exactly
  representable in microseconds verifies. The formatter trimmed trailing
  zeros from the whole ISO string, so it ate the
  zeros of `+00:00` and wrote `...12:00:00.249000+00:`. `verify_witness` then
  refused every such token as `invalid timestamp claim token genTime`, and
  `verify_timestamp_token` accepted it but reported that string as its
  `gen_time`. OpenSSL signs sub-second genTimes whenever an authority sets
  `clock_precision_digits`. A genTime is now written `...12:00:00.249Z`, and
  that is the form a witness's `tsaGenTime` is compared in. Refusals that
  quote an instant with a fraction change with it: `postdates verification
  time 2026-09-28T12:00:00.123456Z` where 0.6.1 wrote `...123456+00:`, which
  is most of them, since the verification time is `datetime.now()`. Refused:
  a genTime with nonzero digits past the sixth, which the verifier cannot
  represent without moving it earlier than the signed instant
  (`RFC 3161 genTime is finer than a microsecond, which this verifier cannot
  represent exactly: ...`, the rule `receipt.release_chain` already applied).
  The direct token verifier in 0.6.1 accepted those genTimes by truncating the
  fraction; it now refuses them. Trailing zero digits beyond the sixth remain
  accepted.
- Token bytes that name no instant or no decodable OID are refused by name.
  The TSTInfo is parsed from the unauthenticated extraction before either
  OpenSSL verification, so anyone who can write a token file and its sidecar
  could end a verification with `ValueError`. A genTime of fourteen digits
  that is no calendar instant (month 13, February 30th, a leap second, year 0)
  is now `invalid RFC 3161 genTime: '20261301000000Z'`. An OID arc whose
  decimal form would exceed 4,300 digits, which the interpreter refuses to
  write, is `oversized OID subidentifier in RFC 3161 token`, and the decode
  stops as soon as the bound is crossed. Previously parsed genTimes still
  accepted, and OIDs still decoded, keep their parsed values.
- A creation claim at either end of the datetime range is decided, not
  crashed on. The lead check shifted the claim by the allowance
  (`claim - timedelta(seconds=300)`), which has no datetime for a record
  claiming the first minutes of year 1, and converting
  `0001-01-01T00:00:00+14:00` to UTC has none either. Both raised
  `OverflowError`, which is not even a `ValueError`. The checks now compare
  differences of instants, which decide every such case and every other case
  exactly as before (a differential property against the old comparisons
  checks the verdict, and the text for whole-second instants), and a claim
  with no UTC instant is the existing `invalid timestamp claim recordedAt:
  '...'`.
- Deep or oversized JSON in a witnessed tree is refused. The record, its
  sidecar, the chain genesis and a trust bundle are all producer-written, and
  `json.loads` let 100,000 levels of nesting out as `RecursionError` and a
  5,000-digit integer out as a bare `ValueError`. They are now decoded by
  `receipt._bounded_json`: `json.loads` with fixed ceilings of at most 128
  nested containers and at most 4,300 digits in an integer literal. Acceptance
  below those ceilings can still depend on the caller's remaining stack and
  the interpreter's configured integer-digit limit. A recursion or integer
  conversion failure in `json.loads` becomes `JsonBoundError`, translated to
  the same `cannot read JSON <path>: ...` refusal as exceeding a ceiling. A
  `JSONDecodeError` keeps `json.loads`'s message. New refusal: a JSON value
  nested more than 128 deep.
  0.6.1 accepted such a record whenever `json.loads` could parse it, and
  refused such a sidecar, genesis or bundle by its shape
  (`record must be a JSON object: ...`) or its content; each now gets the
  depth refusal. A trust bundle whose payload canonical JSON
  cannot encode (NaN, an infinity, an integer beyond the Number range), which
  crashed the canonical check that runs before the commitment is compared, is
  now the existing `TSA trust configuration is not canonical JSON: <path>`.
  The bundle checks keep their order, so apart from depth a replaced bundle
  refused before gets the same refusal.
- A commit whose `tree` or `parent` header has continuation lines is refused
  at the first one. `receipt.snapshot` rejoined every continuation into the
  header's value before refusing it, copying the growing value once per line.
  The tests check refusal at the first continuation and exercise 800,000
  continuation lines through the parser and `select()`. No value holding a
  newline is an object name, so the verdict and the text
  (`commit <oid> is not a canonical commit object`) are what they always
  were; a differential against the 0.6.1 parser checks this.
- `verify_append_gate` refuses malformed candidate ledger and prefix bytes
  with `AppendError`. The ledger and its frozen-prefix manifest are
  candidate-controlled. A manifest that is not JSON, not an object, missing a
  key, or holding a count of `null`, `"x"` or `1e400`, a prefix row that is
  not an object, and an appended row whose `measure`, `source` or
  `responseArchive` is not an object or whose value is NaN, an infinity, a
  5,000-digit integer or nested 5,000 deep each raised `JSONDecodeError`,
  `AttributeError`, `KeyError`, `TypeError`, `ValueError`, `OverflowError` or
  `RecursionError` out of the gate. The new refusals: `prefix manifest is not
  valid JSON: ...`, `prefix manifest is not a JSON object`, `prefix manifest
  lacks <field>`, `prefix manifest prefixLineCount is not a line count: ...`,
  `prefix manifest lineSha256s is not a list`,
  `line <n> (<id>) <field> is not an object`,
  `line <n> (<id>) assertion content is not canonical JSON: ...`, and, for a
  row no UTF-8 can encode (which only a direct caller of `check_prefix` can
  pass), `line <n> is not valid UTF-8`. The decoding bounds get the existing
  `line <n> is not valid JSON: ...`. A rewritten row that is not an object is
  named `(?)`. Under the default integer-digit limit, the crash corrections
  preserve prior accepted verdicts and text except that a row or manifest
  nested more than 128 deep is now refused as not valid JSON. The combined
  changes also intentionally refuse old accepts under stricter appended-row
  checks, including `value: true` (`value is not a JSON number`),
  `observed_at: "2026-99-99"` (`observed_at is not an ASCII YYYY-MM-DD calendar
  date`), and `source_record_id: 7` (`source_record_id is not a string`).
  A process that raised the limit could have had the old gate accept a
  row holding an integer of more than 4,300 digits outside the content
  address; it is now refused as not valid JSON. A direct caller of
  `check_prefix` now gets the strict-count refusal for a `prefixLineCount` of
  `"1"`, `true` or `1.0`, which the old `check_prefix` accepted (the old gate
  applied that check just after it). An input the old code already refused can
  now meet a stricter guard first and get a different refusal: a committed
  manifest whose `prefixLineCount` is the string `"1"` with an empty
  `lineSha256s` was refused as `prefix manifest line hashes disagree with its
  count` and is now refused as `immutable prefix manifest prefixLineCount is
  not a JSON integer`. 0.6.1
  accepted such a row whenever `json.loads` could parse it and the deep value
  sat outside the content address, and took later appends on top of it; the
  bound refuses the row and every later append to a ledger that holds it.
  `expected_assertion_version_id` raises the same refusals for its own
  callers, and a falsy `measure`, `source` or `responseArchive` still reads
  as absent.
- A release manifest past the decoding bounds, or with a count past the
  Number range, is refused. The append gate reaches it: `load_manifest`
  parses a manifest before its filename digest is
  compared, and `json.loads` let deep nesting and 5,000-digit integers out as
  `RecursionError` and `ValueError`. A count such as `state.lineCount` of
  `10**400` passed the schema, which bounds counts only from below, and
  `receipt.canonical` then raised `ValueError`. These are now the existing
  `manifest is not valid JSON: <path>: ...` and
  `manifest bytes are not canonical JSON plus one newline: <path>`. A
  manifest nested more than 128 deep, which the closed-world schema refused
  before (`producer.repo must be a string and non-empty`, for one), now gets
  the depth refusal instead.
- A witness whose `status` is a JSON list or object is refused by name. The
  status was checked for membership in a set, which hashes the producer's
  value, so a list or object raised `TypeError` where a number or a stray
  string got `invalid witness status for <path>: ...`. Both now get that
  refusal.
- The release chain's time bounds decide the ends of the datetime range. A
  producer-signed, witnessed manifest created in the first five minutes of year
  1 made `created_at - timedelta(seconds=clock_skew_seconds)` raise
  `OverflowError` out of `verify_release_chain`, and through it out of
  `verify_append_gate`. So did a `clock_skew_seconds` too large for a
  timedelta, which passes the argument check, and a verification time in the
  last five minutes of year 9999. The bounds are now differences of instants,
  which decide those cases and every other case exactly as before; the
  refusal texts are unchanged. This is the release-chain counterpart of the
  creation-claim fix above.

## 0.6.2

One widening, in the consumer's hands: an anchor can pin more than one
responder certificate under its root. Nothing a 0.6.1 spec accepts or refuses
changes, unless it subclasses `AnchorSpec` with a field or property of its
own named `additional_signers`.

- `AnchorSpec` takes `additional_signers: tuple[PinnedSigner, ...] = ()`, and
  `PinnedSigner(certificate_sha256, spki_sha256)` pins one responder as a pair.
  A timestamp authority replaces its responder certificate periodically while
  the receipts it already issued stay signed by the old one. DigiCert did so
  between 2026-09-03 and 2026-09-04 ("DigiCert SHA256 RSA4096 Timestamp
  Responder 2026 1", certificate SHA-256 `2da09da7…`, SPKI SHA-256
  `753596b6…`). A 0.6.1 spec could pin only one of the two, so a chain that
  spans the change refused either its new releases (old pin kept) or its old
  ones (pin replaced). With the old pin kept and the new one added, both eras
  verify. An auditor can conclude that a receipt verified only if its
  certificate and its key are the two halves of one entry the consumer
  committed; the certificate of one entry with the key of another is refused.
  Membership is the whole rule: `openssl cms -verify -attime` has already
  required the certificate to chain to the pinned root and be valid at the
  token's signed time, so no order across releases is imposed.
- Refused at construction: `additional_signers` that is not a tuple (a list,
  set or generator has no reviewable order, and a list would not hash), an
  entry that is not exactly a `PinnedSigner` (a subclass included), a digest
  that is not 64 lowercase hex characters (checked by `PinnedSigner` and again
  by `AnchorSpec`, so an entry cannot skip the check), and a certificate
  pinned twice, primary included.
- `additional_signers` is keyword-only, and `AnchorSpec` gains no other
  attribute: construction and verification read the pins through a module
  function. So a 0.6.1 subclass of `AnchorSpec` that adds its own fields or
  attributes, one named `signers` included, constructs and verifies as before,
  positionally included.
- With no additional signers every verdict is the 0.6.1 verdict, refusal texts
  included: `RFC 3161 signer certificate is not pinned for <receipt>: <sha256>`
  for an unknown certificate, `RFC 3161 signer SPKI is not pinned for
  <receipt>: <sha256>` for a known certificate with another key. The decision
  is now `_check_signer_pins`, a pure function of the anchor and the two
  digests, and `tests/test_anchor_signer_set.py` checks its acceptance rule,
  refusal texts and order independence exhaustively over 225 anchors by 12
  presented pairs, and agreement with a transcription of the 0.6.1
  comparison over the 9 anchors without additional signers, besides a
  two-release chain whose responder rotates under one root.

## 0.6.1

Two keyring corrections. Both are refusals: values 0.6.0 accepted, one of them
into a verdict it had no business reaching.

- `KeyringSpec` requires an exact `int` threshold between 1 and the number of
  current keys, and refuses anything else at construction with
  `keyring threshold must be an integer between 1 and the number of current keys; found=nan`.
  0.6.0 only compared the threshold, so `True`, `1.5` (with two or more
  keys) and `float("nan")` all constructed a keyring, and only a value
  outside the bounds, such as `float("inf")`, met the existing refusals. NaN was the one that mattered:
  every comparison against it is false, so `len(satisfied) < threshold` was
  false too and `verify_threshold` returned a verification with zero satisfied
  signatures — a keyring that vouched for an empty signature map. An auditor
  can now conclude that a keyring which exists names a real signature count.
  The two existing threshold refusals keep their exact texts, and every
  integer threshold constructs as before.

- `verify_any_generation` takes `allow_legacy: bool = True`. The default is
  the 0.6.0 behavior — the current generation first, then each retired one in
  declaration order — so no existing call site changes. Saying `False` tries
  no retired key and refuses a retired key_id presented in the public-key map
  with the text the threshold call already raises for the same situation,
  `legacy key_id refused for new material: 'old-root'`, before any signature
  is verified; the required-key-material check then narrows to the current
  generation, and a retired signature reaches the existing exhaustion refusal
  with `tried=` naming the current generation alone. 0.6.0 offered no per-call
  choice: an envelope in this shape carrying new material was checked against
  retired keys with no way for the caller to say otherwise. The keyword is
  held to the exact-bool discipline `verify_threshold` holds its own to
  (`allow_legacy must be a bool`).

## 0.6.0

### Commit and tree subjects (#52, #55, #56, #57; breaking)

`verify_append_gate(root, *, spec, base_ref=None, commit="HEAD", ...)` verifies
the tree object named by `commit`. State bytes, release entries, changed paths
and base ancestry come from entered `TreeSnapshot`s; the working tree and index
are never read. With a base, the candidate must be a full commit OID or the gate
refuses `base_ref requires a full commit OID`. The string return keeps the
existing success text. `verify_append_gate_verdict` returns that text as
`AppendGateVerdict.summary` beside `candidate_commit`, `candidate_tree`,
`base_commit`, `base_tree`, `object_format` and `name_repertoire`, so a consumer
can record which commit the gate judged even when `HEAD` later moves.

Append state blobs, including both base and candidate ledgers and prefixes,
decode as UTF-8 with universal-newline translation. Invalid bytes refuse
`state file is not valid UTF-8: {relative}` through `AppendError`. An ordinary
append over a committed `café` row now accepts under UTF-8, ISO8859-1 and C
process locales; previously it falsely reported an existing-line rewrite
under ISO8859-1 and leaked `UnicodeDecodeError` under C.

`verify_corpus_binding(snapshot, journal_bytes, *, spec)` takes an entered
`TreeSnapshot`. A directory argument refuses with
`verify_corpus_binding requires a TreeSnapshot; select one with TreeSnapshot.select`.
One authenticated tree listing supplies content membership, exact spellings,
fold-equal siblings and tombstone absence; bound digests stream from the named
blobs. A content-root gitlink refuses `content root contains a gitlink: {path}`;
a content symlink refuses
`content root contains a symlink where a regular file was recorded: {path}`.
The #44 property tests rewrite, insert and rename files under both content
roots and `.axiom`, then obtain the same verdict, commit and tree OIDs.

`run_verification(root, spec: LoadedSpec, *, base_ref=None, commit="HEAD",
expect_commit=None, expect_tree=None, expect_anchor_set=None,
verify_objects=False)` replaces the split `VerificationSpec`, `spec_path` and
`spec_sha256` inputs. A direct `VerificationSpec` refuses
`spec must be a LoadedSpec returned by load_spec`; a base without the candidate
pin refuses `base_ref requires expect_commit`. `LoadedSpec` is a frozen,
loader-owned record of `verification`, `path`, `sha256` and `pinned`.
`load_spec(spec_path, *, expect_sha256=None)` hashes the source bytes once and checks
the expectation before compiling or executing them; a mismatch refuses
`spec {digest} is not the expected spec {expected}` without running the spec.

An explicit `expect_anchor_set` without a pinned spec refuses
`an anchor pin requires a pinned spec`. The new defaulted
`VerificationSpec.anchor_set_sha256` can supply the anchor expectation under a
matching spec pin; in an unpinned spec it remains the producer's proposal and
does not establish trust. Two conflicting pins refuse
`anchor pins disagree: command expects {direct}, spec expects {declared}`.
The configured anchor filenames are normalized once, their materialized bytes
are hashed into the canonical anchor-set digest, and the digest is compared
before any OpenSSL call. A mismatch refuses
`anchor set {actual} is not the pinned anchor set {expected}`; the digest the
custody pass actually consumed must also equal the materialized digest.

`verify_release_history_immutable(spec, *, candidate, base)` compares two
entered snapshots instead of a directory and a base ref, retaining the
`existing release file was deleted`, `existing release file mode changed` and
`existing release file bytes changed` refusals relative to the resolved base
OID. `verify_base_release_chain(spec, *, base, anchor_dir=None,
enforce_production_pins=True, clock_skew_seconds=DEFAULT_CLOCK_SKEW_SECONDS)`
materializes an entered base instead of taking a root, commit and release-entry
mapping. An explicit `anchor_dir` supplies caller-owned trust material; a
disjoint unused anchor subtree is then excluded from materialization. Anchors
nested under a required release prefix are still written and screened, but the
append gate's cryptographic calls use the caller-owned directory.

The base helper and composed custody stage share the append gate's protected
listing screen before materialization or OpenSSL. Files, trees, empty trees
and every protected ancestor directory's siblings are screened under the
declared repertoire. A regular `releases/extra` beside an empty `releases/EXTRA`
now refuses `tree directory 'releases' contains names that merge under ASCII
case folding: 'EXTRA' and 'extra'`; the base helper previously accepted one
verified release, and the composed command refused only after custody.
Disjoint unused tree-anchor descendants remain excluded with caller trust.

`verify_release_chain(root)` remains a directory verifier with its existing
signature. Its breaking precondition is explicit: it speaks for the directory
as it was read, once, by this process; a caller on a directory it does not own
carries the concurrent-writer residual. Commit-addressed callers use
`verify_append_gate` or `run_verification`, which hand the directory verifier
private materializations. The directory verifier retains component spelling,
symlink and regular-file guards; it probes anchors before the configured-path
and manifest-directory checks, after argument validation and the OpenSSL 3.0
preflight. OpenSSL's `-CAfile` names a private byte-for-byte copy of the captured
anchor bytes even when production pinning and observation are disabled. The
26-case authenticated `--full` battery retains its directory subject.
The docstring describes guarded reads per consumption: a two-release probe
reads the producer key and each TSA anchor twice, and digest observation
requires repeated anchor bytes to agree across releases and roles.

`repository_slug` parses HTTPS/SSH authorities and SCP origins, requiring
exactly `github.com` ignoring ASCII case and two path components. An optional
user, port and trailing slash are accepted; only a terminal `.git` is stripped,
preserving `TheAxiomFoundation/receipt.audit`. Foreign hosts (including Unicode
case aliases), extra components, whitespace, queries and fragments refuse
`cannot derive repository slug from {url!r}`. The origin query
removes only Git's single framing newline before validation.
The SSH-port origin `ssh://git@github.com:22/O/R.git` yields `O/R`, previously
`22/O`. `receipt verify` does not call this helper.

### Verdict fields and command output (#56; breaking)

The seven-field `VerifyResult` identity and object-store group is `commit`,
`tree`, `object_format`, `base_commit`, `base_tree`, `name_repertoire` and
`object_store`. Six are new relative to 0.5.2: `base_commit` already existed.
Candidate identity is reported once selection succeeds; refusals before that
point leave it absent. JSON reports `commit`, `tree`, `objectFormat`, `base`
with commit/tree members, `nameRepertoire` and `objectStore`; the spec record
gains `pinned`.

`receipt verify` adds `--commit`, `--expect-spec-sha256`, `--expect-commit`,
`--expect-tree`, `--expect-anchor-set` and `--verify-objects`. The CLI refuses
`--base-ref requires --expect-commit` and
`--expect-anchor-set requires --expect-spec-sha256`, including through the JSON
error boundary. The four identity/status lines are
`commit <oid> (tree <oid>)`, `base <oid> (tree <oid>)` when supplied,
`names <repertoire>` and `objects ...`. Object-store status distinguishes
`objects not requested`, `objects requested; verification did not complete`
and `objects verified: <count>`; JSON distinguishes `null`,
`{"requested": true, "report": null}` and a report with `objects`, `storeKiB`
and `seconds`.

The binding claim changes from
`binding of the witnessed journal to this working tree` to
`binding of the witnessed journal to tree {tree[:12]}`. Custody without an
auditor-owned anchor pin reads
`custody under the anchor set {digest} the verified tree carries`; with the pin
it reads `custody of the release chain`. `notEstablished` adds
`that the files in any checkout equal the verified tree`, and, when applicable,
`that the anchor set is one the auditor trusts` and
`that the spec's code was trusted`. Spec, commit, tree and anchor-set pins are
the auditor's out-of-band inputs, not assertions supplied by the producer.

### Object reader and declared names (#52, #55)

`receipt.snapshot` adds `TreeSnapshot`, `TreeListing`, `Materialization` and
`ObjectStoreReport`. The context-managed reader type-binds and rehashes fetched
commit, tree and blob bytes against their object names before using them,
walks ancestry over authenticated commit objects, and owns one long-lived
`git cat-file --batch-command` child while entered. Framing failures abandon
the stream; object, byte, path, depth, time and materialization budgets refuse
as work arrives. The acceptance fixture has 20,000 entries and exactly
134,217,728 content bytes and verifies within every default budget. A blob the
verdict never fetches is bound by name and type only; gitlink OIDs are never
fetched.

Git runs under a frozen environment and command allow-list, with an explicit
repository and closing configuration re-audit. The ordinary reader requires
Git 2.36.0; `verify_objects=True` additionally requires Git 2.50.0 and a build
reporting `SHA1_DC`, then runs bounded store-wide `fsck` without refs or index.
The default rehash is plain `hashlib.sha1`. The corruption test flips a packed
object byte and proves the integrity refusal; collision detection itself is
Git's, attested by the build-options preflight. Bare and SHA-256 repositories,
grafts, partial clones and alternates refuse. The shipped reader also refuses
every shallow repository with `shallow repositories are unsupported`, a
stronger rule than the plan's base-outside-boundary residual; use
`fetch-depth: 0`.

The reader interprets committed `.gitattributes` through a bounded,
fail-closed matcher. Exact and ASCII-folded readings each compute their own
final attribute state with last-rule-wins precedence; if either reading
leaves protected `filter`, `ident` or `working-tree-encoding` set or valued,
verification refuses in the existing transforming-attribute words. Repository
configuration never chooses the reading. The same fully pinned commit with
`releases/** filter=evil` followed by `RELEASES/** -filter` now refuses under
both `core.ignoreCase` settings; it previously passed under `true`.
`text` and `eol` remain accepted.
LFS-tracked content roots are unsupported: the raw pointer blob's digest will
not match the journal's content digest. The working tree's transformed bytes
cannot substitute for the committed blob.

`receipt/_names.py` shares the component, device-name, ASCII-fold and 8.3
suffix screens. `CorpusSpec.name_repertoire` and `ChainSpec.name_repertoire`
default to `"portable"` and also accept `"posix-bytes"`; existing spec fields
remain. `CorpusVerification.name_repertoire`, `VerifyResult.name_repertoire`
and `AppendGateVerdict.name_repertoire` report the choice. Mismatched chain and
corpus declarations refuse `spec declares two name repertoires`. Both
repertoires refuse undecodable UTF-8 names wherever quoted or folded and
ASCII-fold-equal siblings; only `portable` applies the component repertoire,
Win32 device table and 8.3 extension screen. `posix-bytes` otherwise compares
exact bytes, with no Unicode normalization or Unicode case-fold model.
`TreeSnapshot.materialize(..., repertoire=...)` requires the keyword and always
screens names it writes as portable, including under `posix-bytes`. The review
proved positive nonportable-name cases and NFC/NFD pairs under `posix-bytes`,
with portable and ASCII-case-collision controls.
The portable-name helper's docstring states the policy's known cost:
rulespec-us at d58cc0c carries 33 non-portable names among 15,216 tracked paths.

### Refusal migrations and removed machinery (#55, #56, #57; breaking)

The whole-listing corpus screen changes the portable-name contexts
`tree entry beside '<sibling>'` and `tree entry examined for a tombstone` to
`tree entry '<entry>'`; the portable-name explanation is unchanged. Both
`removed path ...` tombstone messages retain their complete wording. Required
attested-path completeness now precedes every digest comparison, so a journal
with both an omitted required attested path and a bad content digest refuses
on completeness first. `CorpusSpec` additionally refuses
`CorpusSpec content suffix cannot be the Git dot-dot component: {suffix}`.
Four retained corpus templates interpolate raw paths; `receipt.cli._rendered`
remains the escaping boundary for command output, while a library caller
printing `CorpusError` directly receives those raw paths.

The requirement that every directory above a protected path be listable is
removed for commit-addressed entry points: they read objects and write ordinary
files. The POSIX requirement remains, including for their private
materializations and the append gate's caller-owned anchors. The shared
regular-file reader requires `os.O_NOFOLLOW` and now refuses
`state files cannot be read with secure descent on this platform (os.O_NOFOLLOW is unavailable); receipt requires a POSIX platform`.
The parenthetical was `(os.open lacks dir_fd support)` in 0.5.2; descriptor
descent was removed, not the platform requirement (plan erratum r3l).

The append gate retains a narrow adapter for a nonexistent base's old
`git rev-parse` diagnostic. An existing blob OID supplied as `base_ref` is an
accepted exception to exact text: Git's first line,
`error: <oid>^{commit}: expected commit type, but the object dereferences to blob type`,
is omitted because snapshot selection normalizes resolution failures. Both
versions refuse. The harness and re-pin record name this exception; they do
not broaden message normalization to hide it.

The removed `release_chain` names are `assert_secure_descent_supported`,
`hold_release_root`, `assert_release_root_unchanged`, `confined_state_descriptor`,
`read_state_descriptor`, `_working_release_files`,
`assert_file_modes_authoritative`, `WORKING_TREE_SCAN_OPTIONS`,
`assert_index_carries_no_protected_alias`,
`assert_index_hides_no_working_tree_change`, `assert_state_path_tracked`,
`assert_index_agrees_with_tree`, `assert_release_file_still_indexed`,
`assert_index_content_bound`, `assert_release_root_index_regular`, `_blob_id`,
`git_tree_entries` in full, `git_file_entry`, `git_blob_bytes`,
`materialize_base_tree`, `resolve_base_commit`, `SEARCH_ONLY_DIRECTORY_FLAG`,
`DIRECTORY_OPEN_FLAGS`, `DESCENT_REQUIRES_DIRECTORY_READ`,
`unreadable_directory_error`, `_is_symlink_at`, `ConfinedState`,
`PATHSPEC_ENVIRONMENT`, `_git_environment`, `_git_run`, `_git_bool`,
`_observed_git_category`, `CE_INTENT_TO_ADD`, `CE_VALID`, `CE_SKIP_WORKTREE`,
`INDEX_DEBUG_LINES`, `_INDEX_DEBUG_FLAGS_RE`, `_IndexRecord`,
`_split_index_debug`, `_parse_index_records`, `_index_entries`,
`_all_index_entries`, `_fold_component`, `_folded_parts`, `_surface_alias_paths`,
`_exact_relative` and `_assert_no_symlinked_release_component`. Their subjects
were checkout/index agreement, descriptor lifetimes or readers whose callers
were deleted. `GitEntry` moved to `snapshot.py` and remains re-exported from
`release_chain`.

The removed `append_gate` names are `_git_output`, `_resolve_base_commit`,
`_manifest_at_ref`, `_set_root` including its descriptor-holding return,
`_staged_surface_changes`, `_StateSnapshot`, `_read_state_snapshot`,
`_assert_state_unchanged`, `_assert_states_unchanged`, `_assert_root_unchanged`,
`_bind_new_release_files`, `_hold_release_root`, `_assert_release_root_unchanged`,
`_assert_release_tree_confined`, `_confine_state_path`, `_nul_paths`,
`_surface_directories`, `_enumerate_surface_directory`, `_unenumerable_surface`,
`_assert_listing_complete`, `_warning_is_outside_the_surfaces`,
`assert_protected_surfaces_enumerable`, `GIT_WARNING_PATH_RE` and
`MAX_SURFACE_WALK_ENTRIES`. `_check_release_proposal` and
`_check_release_chain_without_base` are replaced by the selected-tree flow.
`tests/test_append_gate_diagnostics.py` is deleted: every test targeted
`_set_root`, `_resolve_base_commit` or `_manifest_at_ref`. Five direct-directory
reader tests were relocated to `tests/test_release_chain.py`, where their
subjects still exist.

The removed `corpus` names are `_list_directory`, `_directory_generation`,
`_DirectoryGenerations`, `_TombstoneIndex`, `_fold_survivor` and its filesystem
lookup, `_assert_spelled_by_its_directory`, `_SpellingWork`,
`_assert_no_symlinked_component`, `_assert_no_aliasing_root_component` and its
stat checks, `_regular_file_digest`, `_FileIdentity`, `_AncestorPrefix`,
`_SweepWork`, `_assert_tombstones_absent`, `_tree_content_paths`,
`_assert_no_merging_entries`, `_ascii_upper` and `_win32_device_basename`.
Shared screens replace the local name helpers. `MAX_TOMBSTONE_WORK`,
`MAX_SPELLING_WORK` and `MAX_SWEEP_WORK` are removed; the latter was 262144,
with refusal
`the closed-world sweep would read more than {MAX_SWEEP_WORK} directory entries; the tree cannot be closed`.
`MAX_TREE_ENTRIES` bounds immutable tree width instead. The closing membership
re-sweep, identity re-check, second tombstone pass, POSIX change-time
precondition and `tree changed during verification` refusals disappear with
the live filesystem subject. The imported `PORTABLE_NAME_RE`,
`WIN32_RESERVED_DEVICE_NAMES`, `SHORT_NAME_PUNCTUATION` and
`ALIAS_CAPABLE_SUFFIX_RE` remain available from `corpus`.

### Harness subject and measured differential (#54, #56, #57)

Lane E committed the mutated fixture before verifier changes and ran each
moved case with both readers on the clean main checkout, then with the oracle
on a detached checkout and the port on the main worktree. It checked clean
status, no ignored files and index-tree equality with `HEAD^{tree}`; the
fixtures copy only `ledger/` and `releases/`, with no `.gitattributes`. All 94
baseline cases passed before and after this fixture change. The 0.6 census is
26 re-pinned cases (18 append and 8 ledger), 68 unchanged, 7 Lane C additions
and 7 Lane B additions: 108, comprising append 28, ledger 43, attest 20 and
Brier 17. Lane B recorded 108/108 with zero skips and a separate port-only
production-tree differential of 17/17: both acceptance texts and all 15
retained mutation markers matched against the authenticated `9dafe81` tree.
After a candidate commit, an unstaged rewrite of ledger line 129 deliberately
makes the append-only directory oracle refuse while the port accepts the
unchanged commit. The complete fixture, exception and measurement record is
[`receipts/repin-0.6-tree-object.md`](receipts/repin-0.6-tree-object.md).

### Stated residuals

The plan's STATE rows remain: a same-owner writer to the repository's
configuration files, which every git process re-reads — detected by the
closing re-audit, not excluded — and a direct `verify_release_chain` caller on
a live directory (row 3); shallow: a base outside the boundary refuses,
`fetch-depth: 0` (row 7; the shipped reader's stronger all-shallow refusal is
recorded above); attributes and filters for checkouts and for a direct
`verify_release_chain` caller (`text`, `eol`, `core.autocrlf`, LFS pointers,
whatever the checkout applied; row 9); the checkout's half of name folding and
Win32 aliases, repertoire named in the verdict (row 12); binding — the journal
cannot bind the tree that holds the manifest, #35 is the later closure — and
collision substitution, STATE by default and CLOSE to the reach of git's own
detector under `--verify-objects`, because the rehash is `hashlib.sha1`, plain
SHA-1, and would accept a colliding pair substituted under one OID (row 13);
stale GitHub test merge: ancestor check kept, both OIDs printed, branch
protection is the consumer's remedy (row 14); private materialization:
`mkdtemp` 0700, written once by this process, a same-uid writer is inside the
process's trust boundary (row 15); append-gate trusted anchors:
`trusted_code_root` unchanged, at the trust level of the gate's own imported
code, a commit-addressed `trusted_anchor_commit` is a later non-breaking
addition; `receipt verify` trust otherwise unestablished, a spec field alone
is the producer's proposal, custody narrowed to the anchor set the verified
tree carries (row 16); OpenSSL pathname reads for a direct
`verify_release_chain` caller on a live directory, where OpenSSL still reads
receipt paths in that directory (row 18); producer-controlled spec code unless
the spec is pinned, since without `--expect-spec-sha256` arbitrary code from
the verified repository runs inside the verifier and can defeat every other
row, while under a pin a mismatching spec never runs (row 19); release
identity: the exact-target checks are recorded evidence in the release notes,
reviewed by the release peer rather than re-run by it, with closure requiring
the tag on the reviewed head OID itself under a merge-commit merge (row 20).
`tsa.py` and `attest.py` remain directory verifiers: their upstreams verify
record directories with no commit under review.

## 0.5.2

A refusal release. Nothing new is verified; four classes of input that used to
reach a PASS, or reach it without the check that was supposed to decide it, are
refused instead. It closes #32, the tracking issue for the gaps found in the
2026-09-01 review, in four pull requests — #40, #39, #38 and #41 — plus the
smaller items below.

### The TSA witness lane (#40)

A legacy v1 witness could satisfy a multi-anchor trust bundle with one
producer-selected token, because the spec required at least one signer identity
per bundle rather than one per anchor while v1 verifies exactly one token. Both
halves are closed: `verify_witness` refuses a v1 witness whose legacy bundle
configures more than one anchor, and `_load_trust_bundle` refuses a bundle
anchor the spec carries no identity for. This is a breaking change for a
consumer whose legacy bundle configures two or more anchors, and it is the
intent of the fix.

Existence was taken for agreement. An anchor's declared root and allowed
signers were compared with its pinned identity only for the anchor a witness
selected, so a rotation bundle reusing an active anchor id could activate a
bundle whose anchor contradicted the identity pinned for it with nothing
comparing the two. Every anchor's declared root and signers are compared with
its identity at load now, and the root material itself — path, PEM hash,
certificate hash, actual SPKI — is validated there through the same
`_root_material` helper selection uses. The single-certificate rule for a
pinned root is OpenSSL's own count (`openssl storeutl -noout -certs`) rather
than a pattern of ours, with a new refusal for a root whose certificates
OpenSSL returns no total for.

The record and the response are read once each, through a single descriptor
opened with `O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK | O_BINARY` where
the platform defines each flag, and `fstat`ed for the regular-file rule.
OpenSSL is handed private byte-for-byte copies of exactly those bytes rather
than repository paths: `-data` is the read the witness digest was taken over,
`-in` is the read `tokenSha256` describes, `-CAfile` the read the root's pins
describe. The same discipline reaches the trust bundle, the witness sidecar and
the chain genesis file — `_load_json_once` for the sidecar and genesis, and
`_read_json_once`, which returns the captured bytes beside the payload so the
canonical-JSON comparison, the commitment hash and the size are all answered
from one read, for the trust bundle.

The record, the response and the pinned root are read through descriptors
anchored at the records root rather than checked by name and re-opened by whole
pathname: each interior component is opened relative to the descriptor above it
and the leaf relative to the last, every descriptor staying open until the
bytes are read. The records root's own descriptor opens without `O_NOFOLLOW`,
so a records tree that is itself a link still verifies while a link below the
boundary keeps its refusal. The trust bundle, the sidecar and the genesis keep
the one-read discipline but still open by whole pathname, so `records/trust` is
the one component below the root that no walk looks at. Every component of a
witness token path is `lstat`ed from the records root down and a symlink at any
of them is refused by name. Where `os.open` takes no `dir_fd`, an anchored read
is refused rather than quietly falling back to the check-then-open race.

Trust transitions run over one persistent authority component graph, built per
verification from every active and pending anchor, joining equal `(ID, root
SPKI)` authorities and shared signing keys whether or not an occurrence is
skipped, and never deleting an edge — so a skipped rotation or rename still
counts as history and the order of an anchor array cannot change a verdict. A
pending bundle whose two anchors resolve to one historical class is refused,
naming both anchor slots and every authority identity in the class they share.
A rotation importing another class's signing key meets that same refusal where
that class holds its own slot in the bundle, and a verdict of its own
otherwise, naming the rotating anchor's authority and every identity of every
class whose key it took. A rename is measured against the class's current
signers, the union over its active occurrences in its newest active era, as an
interval rather than an equality, so an authority whose signer rotation has
already activated can still be renamed. A pending-only authority contributes
exactly one candidate, its newest occurrence whatever names it has been filed
under, so a multi-version catch-up is witnessable rather than counted as two
authorities.

A chain walk has a public step. `verify_witness_step` takes the earlier
records' pending updates as `prior_pending_updates`, derives this record's own
from the bytes it authenticates, evaluates the two together, and returns the
derived list beside the evidence in a public `WitnessStep`, so a walker carries
a record's updates forward from the verification rather than from a read of its
own. The supplied-versus-derived comparison runs both ways now, so an update
entry the one read did not derive is refused and named. `verify_witness` keeps
0.5.1's signature, and `TokenEvidence` keeps 0.5.1's fields in 0.5.1's order.

A cached preflight runs `openssl version` before any trust bundle is read and
refuses anything but OpenSSL 3.0 or newer, naming the banner it found. And
`_decode_oid` decodes a policy OID's first subidentifier in full base-128
instead of reading its combined first two arcs from a single octet — recorded
as a corrected baseline defect rather than a stricter rule.

The offline suite gained real RFC 3161 coverage where it had none:
`tests/test_tsa.py` goes from 8 test functions to 121 — 159 collected cases —
driving `verify_witness` and `verify_timestamp_token` end to end over genuine
`openssl ts -reply` responses from the two local authorities the corpus fixture
already generates.

### The corpus closed world (#39)

Every name in a corpus is a portable name. Five filesystem models are replaced
by one repertoire rule — ASCII letters, digits, `.`, `_` and `-`, not ending in
a period and not a Win32 reserved device basename — asked by a single screen
that refuses with one message. The policy is priced rather than asserted: a
census over thirty-seven distinct `rulespec-*` repositories at their
`origin/main` heads on 2026-09-03 found thirty-six carrying no tracked path
outside that repertoire, and `rulespec-us` at d58cc0c carrying 33 of 15,216
that do. Those corpora refuse verification until the names are respelled, and a
consumer needing more widens `PORTABLE_NAME_RE` in this module and takes the
modelling back — the repertoire is the module's, not a field on `CorpusSpec`.

Suffix matching was case-sensitive while path names were case-folded, so a file
could be invisible to the sweep and present in the tree at once. The journal
classifier and the tree sweep share one case-folding suffix predicate now, and
content-root membership is decided by component-wise fold keys, so what kind a
path is does not depend on the host. Every swept entry is judged from a single
`lstat`, so a Windows junction is not descended as an ordinary directory, and
every listing compares entry names pairwise on the fold key so two entries a
case-insensitive volume would merge refuse before either is classified. Every
component of every bound attested path must appear in a listing of its parent
under exactly the declared spelling.

Every walk and every parse in this module has a ceiling, charged as work
arrives rather than after it is done. One residual is stated rather than fixed:
`release_chain.jsonl_line_offsets` splits the same journal in the custody pass
that runs first, with none of these bounds — that module is pinned byte for
byte by a differential harness, so bounding it is its own change against its
own harness. The spelling walk and the closed-world sweep each take a per-entry
budget charged one entry at a time. Journal parsing gains size and cardinality
budgets enforced before the work they bound: a row count taken by counting line
feeds before any row is parsed, a per-row byte cap, a per-gate evidence-entry
cap, and a stated 64 MiB total checked on the raw payload before anything else
looks at it (0.5.1 bounded none of this). The
gate and removed-path budgets charge the exact JSON structure each item renders
to, and the rendering bound moved into a new `src/receipt/_render.py`,
importing the standard library alone, so the corpus module charges the same
string the CLI prints. The journal row cap is a consumer pin, defaulted, validated at construction
against a derived ceiling.

A tombstoned attested path could remain on disk while `removedPaths` asserted
its removal. The absence pass is one function called twice — once before the
hashing and once after the final identity re-check over a fresh index — so a
removed path that reappears during verification refuses instead of being
reported as removed. Each pass indexes with `os.scandir` inside a `with` block,
charging each name as it arrives and reading each directory it touches once —
once per pass, not once per verification, because the second pass exists
precisely so that nothing the first concluded from a cached listing goes
unrechecked — under one running entry budget carried across both.

Verdict emission is restricted to a named codec allow-list: the module writes
UTF-8 alone, and where it falls back to ASCII the stream's codec must be one of
61 named single-byte code pages, everything else refusing through the render
boundary. Every value a refusal quotes goes through the quoting helper (72 call
sites in the shipped module, counted by AST), the trusted verdict line prints
last so attacker-derived detail cannot scroll it away, and a partial write is
repeated at both layers until the payload is gone rather than discarded.

Bound-file hashing reads exactly the size captured at `fstat`, refusing a file
that shrank or grew while being read rather than hashing to a live EOF a writer
controls. A generation recorder is built before anything reads the tree and
carried into every directory read the run makes, its stamps re-stated forwards
and then backwards, so a change is caught if it lands before that directory's
final re-read. And `verify_corpus_binding` refuses at entry on any non-POSIX
platform, because the generation stamps rest on `st_ctime` meaning the inode
change time, which Windows CPython does not report.

### Append-gate confinement (#38)

A gate-only proposal that also rewrote an unclassified file returned OK with no
immutability check. The surface classification returns the unclassified remainder now: on the
gate-only exit an unclassified change on the release surface is refused and any
other unclassified path is named in the success text, so nothing rides along
silently; a proposal that touches the data surface runs every immutability
check instead. The release root's proper ancestors are on the release surface
— with a root of `data/releases`, replacing `data` decides whether there is a
release root at all — and the index's own changed set is classified beside the
working tree's, the union deciding, so a rewrite staged into the commit under
review cannot ride a verdict the working-tree diff could not see.

Ignored files were dropped from the untracked half of the changed set by
`--exclude-standard`, so a gate change carrying its own ignore rule could add a
second ledger and still be told the data surface was unchanged. They are
enumerated beside the untracked listing now and folded into the same changed
set, restricted to the surfaces the verdict speaks for — the two the spec names
and the release root — because everywhere else an ignored file is in no commit
and proposed by nothing.

A listing that exits 0 is not thereby a complete one: `git ls-files --others`
exits 0 while warning that it could not open a directory and omitting that
subtree. `assert_protected_surfaces_enumerable` walks every protected surface
itself with `os.scandir` before any listing is believed, descending no symlink,
bounded by `MAX_SURFACE_WALK_ENTRIES`, charged inside the scandir iteration
before each name is kept, and refusing on the first `OSError` a listing raises
other than `ENOENT` or `ENOTDIR` — absence is not a withheld listing, and a
checkout with no release root yet passes for that reason. Beside it, the stderr
of the four classification reads is attributed rather than discarded, so a git
warning naming a protected path refuses while one outside every protected
surface is left alone.

Every surface match is by exact spelling, which is what makes it a comparison
and what makes it blind to a second spelling of the same path on a filesystem
that folds names. `release_chain.assert_index_carries_no_protected_alias` reads
the whole index once, with no pathspec, and refuses any entry fold-equal to a
protected path or lying under a fold-equal prefix of one that is not spelled
identically — and it takes the caller's configured surfaces now, deriving its
protected set the way the surface enumeration derives its directories, so an
entry spelled `Scripts/check_append.py` under a `scripts/**` gate pattern no
longer classifies as merely unclassified.

A guard that read four caching settings and believed them — added and removed
inside #38's own branch, so no release ever shipped it — is gone, and
`release_chain.WORKING_TREE_SCAN_OPTIONS` spells five settings out (those four
and `feature.manyFiles`) on the command line of every git read the verifier and the gate make, with one deliberate
exception in the helper that asks git what a setting *is*. (`receipt.attest`
runs its own git commands without them; it reads commit history rather than a
working tree.) The options change no verdict about any tree. A read that refreshes the index
— `git diff` against a base does, when its cached stat data has gone stale —
rewrites it under `core.untrackedCache=false` and drops an untracked-cache
extension it finds there; the refresh changes no entry's stage, mode, object
id or flag word, which is all the reads compare.

Each state file is read once, through a component walk, an `lstat`, an
`O_NOFOLLOW|O_NONBLOCK` open, an `fstat` required to be the same regular file,
and one read through that descriptor — and those bytes feed every consumer
rather than each re-opening the path. `assert_state_path_tracked` requires each
state path to be exactly one stage-0 entry at 100644 or 100755 recording
content, refusing an indexed ancestor at any mode along with absent, 120000,
160000, unmerged and intent-to-add entries. `assert_index_content_bound` binds
the blob the index records for a protected path to either the base tree's blob
or the blob id of the bytes just verified. The release root is walked component
by component and then held, and that confinement walk runs at the top of
`verify_release_chain` itself, so `receipt verify`'s custody pass carries it
too rather than it being the gate's alone. Every directory above a protected
path must be listable by the verifier — a listing is the only thing that binds
the spelling of what a directory holds — and because these reads open through
directory descriptors, receipt states a POSIX-platform requirement in
`README.md`, in both module docstrings and in the refusal text, and refuses on
Windows rather than reading state through a weaker path. Post-cutover binding
values are shape-checked rather than merely present.

### Spec validation and the verdict boundary (#41)

`producer_spki_sha256 = None` passed straight to the signing module, which
reads `None` as "no pin requested" and skips the comparison, so a chain
re-signed under a substituted key passed custody and the command failed only
downstream, slicing a prefix off `None` — the wrong reason, not a live false
PASS at the command level. An empty `anchors` mapping
was the same hole from the other side: the receipt-set equality passed
vacuously, no witness was verified, and the verdict read "the 0 pinned RFC 3161
authorities ()". `ChainSpec` and `AnchorSpec` validate at construction now —
every pin 64 lowercase hex, `policy_oid` dotted decimal, `anchors` a non-empty
mapping of non-empty names to `AnchorSpec`, every relative path a
`PurePosixPath` with at least one component, not absolute, with no `..`. A spec
that pins nothing is a configuration error, not a policy.

A spec that raised `SystemExit` exited the interpreter with its own status and
printed no verdict, because every boundary in `verify` and `cli` caught
`Exception` and `SystemExit` is not one. The boundaries catch `BaseException`
and re-raise only `KeyboardInterrupt`; a non-`Exception` raise is quoted with
its type. Two boundaries #41 did not reach — the two in `cli._refuse` that
print a refusal — still caught `Exception`, so a spec that left `sys.stderr` or
`sys.stdout` holding an object whose `encoding` raises `SystemExit(0)` made a
refusal exit 0 with nothing printed; this release closes those two the same
way (found in the release PR's peer review). `asyncio.CancelledError` is converted too — this library is
synchronous, so the only way it arrives is a spec raising it explicitly, which
is the same trick under another name.

The three OpenSSL invocations reopened the receipt path by name, so nothing
held the file still between the `-text` inspection, the `-verify` and the token
extraction, and the tree under audit could present one token for its genTime
and policy and another for verification. `_receipt_bytes` reads each receipt
once through one descriptor — `O_NOFOLLOW` where the platform has it, then
`fstat` compared against the preceding `lstat` by device and inode — and every
call is fed a private snapshot. A receipt that exists but cannot be opened
refuses as `cannot read RFC 3161 receipt … PermissionError` before OpenSSL is
invoked, where it used to surface OpenSSL's own `Permission denied`.

Smaller, in the same PR: a non-zero digit past the sixth fractional place of a
genTime refuses rather than being rounded down and reasoned from, while zeros
past the sixth name the same instant and are accepted; witness times render
microseconds whenever the token carries them. `--base-ref` reports the resolved
commit rather than the caller's spelling — `VerifyResult.base_commit`, the
history detail's `at <ref> (<oid>)`, and `history.baseCommit` in JSON.
`VerifyResult.ok` requires all of `REQUIRED_PASSES = ("custody", "binding",
"declaration")` to have completed rather than passing vacuously over an empty
list; no path through `run_verification` produced such a result, so this
hardens the public dataclass for library callers rather than closing a live
false PASS. A spec path's final component is checked for a symlink as supplied,
before `resolve()` has already followed every link. The custody detail quotes
the full head manifest digest beside the filename, because the digest is what
an auditor compares out of band. And the two `subprocess.check_output` calls in
the append gate capture stderr and fold the bounded diagnostic into the
refusal, so the library no longer writes over its caller's output while
refusing without a reason.

### Also in this release

`pyproject.toml` sets `pythonpath = ["src"]` under `[tool.pytest.ini_options]`
(#42). A shared venv holds one editable pointer, which `uv run` rewrites to
whichever project directory ran last, so `import receipt` under pytest resolved
through that pointer and a suite started from one worktree could be importing
another worktree's source — a green run proving less than it appeared to.
Pytest prepends the rootdir's own `src` before collection now. CI is
unaffected; a fresh venv per job has nothing else to resolve to.

`append_gate.verify_append_gate` refuses a candidate root that is not there
(#46). `_set_root` recorded the root's identity with an unguarded open, so a
`--root` naming nothing, or naming a regular file, or reached through one, or
spelled through a symlink loop, escaped as the OS's own `FileNotFoundError` or `NotADirectoryError` for the
first three shapes, and for a loop as a bare `OSError` (`ELOOP`) or, on CPython
3.11 and 3.12, as `pathlib`'s own `RuntimeError` from `resolve` — carrying the
OS's message rather than the root, where every other refusal in the module is
an `AppendError` naming what it refused. `receipt verify` never reaches this
code (its own `--root` check refuses a non-directory earlier, in its own words),
and the consumer command that does reach it, Chronicle's append-check script,
catches `AppendError` alone, so the bare exception escaped that boundary and
ended the run non-zero with a traceback: nothing was ever accepted that should
not have been, and a library caller got an exception from outside the module's
vocabulary. All four refuse as `candidate root is missing or not a directory:
<root>` now — the words state what was tested, and no more — from the open
itself for the first three, rather than from a check placed ahead of it, and at
the resolve for a loop where `pathlib` reports it there, before any git command
is run. The vocabulary holds for the gate alone: `verify_release_chain`,
`verify_release_history_immutable` and `run_verification` still resolve their
root outside a boundary, so a root spelled through a loop raises there as it
did in 0.5.1; `receipt verify` refuses it first, in its own words.

Both verifier entries refuse a git environment that would redirect their reads
(#45, the part that is a check rather than a redesign). `GIT_DIR`,
`GIT_WORK_TREE`, `GIT_INDEX_FILE`, `GIT_OBJECT_DIRECTORY` and
`GIT_ALTERNATE_OBJECT_DIRECTORIES` can each decide which repository, working
tree, index or object store some git read this package makes — the base resolution, an index
read, the release-root scan, the intent-to-add detection — resolves in, rather
than the checkout named as `root`, while the verdict still speaks of the
checkout named. `verify_release_chain` refuses before it resolves the root it
was given; `run_verification` asks before its optional history pass, so
`receipt verify --base-ref` refuses before any base is resolved, and
`verify_release_history_immutable` asks at its own entry; `verify_append_gate`
refuses ahead of its platform, spec and root checks; all saying `{NAME} is set in the
environment and would redirect git reads; unset it`; `receipt verify`'s custody
pass answers the same way. They are refused rather than dropped for the child
processes: a drop would leave the verifier's own environment redirected while
its children's was not, and both modules read the candidate tree directly as
well as through git, so the two halves of one verdict would then be about two
trees. Pinning `GIT_DIR` to `<root>/.git` for every read — stating a command's
target rather than merely not overriding it — is 0.6 work, and so is asking it
of every helper rather than of the public entries: a caller reaching another
`release_chain` helper directly is still unguarded, and so is `receipt.attest`,
which runs its own git commands under the ambient environment and is neither
guarded nor claimed to be. One
consequence is stated rather than hidden: git sets some of these variables in
its own hook environments (measured on git 2.53.0: `pre-commit`,
`prepare-commit-msg`, `commit-msg` and `post-commit` run with
`GIT_INDEX_FILE`; a server-side `pre-receive` with `GIT_DIR`,
`GIT_OBJECT_DIRECTORY` and `GIT_ALTERNATE_OBJECT_DIRECTORIES`; `pre-push` and
`post-checkout` with none of the five), so a consumer that had wired either
entry into one of the former is refused there; the invocation both are written
for is a CI job over a checkout. `README.md` names the five variables beside the rest of the
requirements.

### What a 0.5.x verdict speaks for

The subject of every check in this release is the working tree as the run read
it, and the working tree is not the commit. A 0.5.x PASS speaks for a clean
checkout of one commit, read once, with no concurrent writer. Bytes are read
once — the two state files through directory descriptors, everything else
(manifests, signatures, RFC 3161 receipts, anchors, the corpus's content files)
by whole pathname, each once and each `fstat`ed against what was opened — and
the gate re-reads the state files and the release root at its end, which
establishes that a path held those bytes at the reads the run made; a commit's content is
bound per protected path where the index differs from the base, with no
coherent-tree guarantee across correlated files; and every descriptor held is a
comparison at two instants rather than a confinement of the reads between them,
so a directory swapped after a walk and swapped back before the closing check
is not seen. The append gate's push path binds no commit at all, because with
no base ref there is none to bind: what that path verifies is the tree in front
of it. The corpus sweep says the same thing in its own terms: its closing
passes narrow the window in which a change goes unseen but cannot close it, and
the span after each directory's last re-read remains.

Closing that means verifying the committed tree object rather than the working
tree — the append gate's state files read out of the commit under review, the
corpus's content roots and attested files read out of its tree object — which
changes what these verdicts are about rather than adding a check to them. That
is 0.6, tracked as #43 for the gate and #44 for the corpus.

### Closes #32

Closed by #40 (TSA witness lane), #39 (corpus closed world), #38 (append-gate
confinement) and #41 (spec validation and the verdict boundary), with #42, #46
and the checkable half of #45 landing in this release PR.

The mutable-working-tree class is closed to 0.5.x work. A new finding in it — a
window between a read and the verdict, a writer active during a run, a state
file or content root that can change after the check that read it — goes to #43
or #44 rather than becoming another check on a tree that can still be written
to while the answer is being formed.

## 0.5.1

Released 2026-08-17. See the [v0.5.1
tag](https://github.com/TheAxiomFoundation/receipt/releases/tag/v0.5.1): the
verdict names the anchor set custody consumed, closing #24.

Earlier releases are recorded on their tags; this file begins at 0.5.1.
