# Home Assistant Assist Sentence Generator

This project provides a privacy-first workflow for proposing and exporting
Home Assistant Assist custom sentences. It is designed to be used as a
reusable VS Code/Copilot skill, but the core workflow is also usable as a
small Python module.

## Important privacy boundary

The official Home Assistant MCP tools expose their results directly to the
assistant context. They do not provide a user-visible review and
anonymization step before transmission. Consequently, this project **does not
call the MCP or an LLM**. A caller must first provide an inventory that has
been reviewed and sanitized. Secrets are rejected, and reversible
anonymization is available for local use; it is not a guarantee against every
leak.

Do not pass tokens, passwords, URLs containing credentials, private keys,
presence data, or other sensitive configuration to the model. Use synthetic
fixtures until the user has explicitly approved the exact categories,
destination, and risks.

## Usage

Install the module and its YAML parser with `python -m pip install -e .`.
For the optional offline grammar audit, use `python -m pip install -e ".[audit]"`.
The audit extra pins the packages used by Home Assistant Core 2026.12.1;
it is not a compatibility guarantee for other versions.

```python
from pathlib import Path
from assist_sentence_generator import SentenceProposal, export_sentences

export_sentences(
    Path("export"),
    "fr",
    [
        SentenceProposal(
            "HassTurnOn",
            ("allume {name}",),
            slots={"domain": "light"},
        )
    ],
)
```

The output is native Home Assistant YAML under
`custom_sentences/<language>/`. Existing files are never overwritten unless
`overwrite=True` is explicitly supplied after review. Overwriting creates
an adjacent `.bak` file and refuses to replace an existing backup. Fixed `slots` are
preserved in separate data blocks, so a sentence can constrain an intent to
a domain without merging it with less restricted sentences for the same
intent.

Generic domain-level templates can use `{name}` and a fixed domain slot
without an entity inventory. They remain drafts: they do not prove that any
matching entity is exposed to Assist or that a phrase resolves uniquely.
Entity-specific candidates use a separate, stricter workflow and require a
complete reviewed inventory.

Generation should add useful coverage, not maximize sentence count. The French
native catalog already recognizes many common formulations; duplicating them
can create ambiguity rather than improve coverage. Keep only novel phrases
after offline recognition, and treat ambiguity as a review finding.

## LLM adapter contract

`build_generation_request` is the boundary for a future LLM adapter. It can
only be built after `PrivacyGate.inspect` and explicit approval. The adapter
must return `SentenceProposal` values; it must not call device actions,
modify Home Assistant, or decide removals. Native intents supplied in the
request are context for preference, not proof that they exist on the user's
instance. The request is hashed and must match the exact payload that was
reviewed; changing the inventory, language, native-intent list, or safety
flags after approval is rejected. The request inventory is immutable, so an
adapter cannot alter the reviewed data in place.

`generate_proposals` accepts that host-provided adapter explicitly and checks
its output. No provider SDK, MCP transport, or network credential is embedded
in this repository; the VS Code/Copilot host must supply the adapter.

`generate_french_candidates` proposes entity-specific candidates for lights,
sensors, binary sensors, fans, compatible thermostats, media players and
vacuum cleaners. It requires a complete inventory with verified Assist names
for every entity; each candidate additionally needs verified exposure, a
non-sensitive effect, a verified native intent and, when relevant, verified
capabilities. Areas, floors and other entity names are checked for exact name
collisions. All switches are unsafe and excluded, even when exposed. Scenes
are excluded because their effects may include unsafe devices; to-do actions
need a separately reviewed item inventory. Exclusions are returned with
reasons. These are **review-only previews**: semantic collisions, live
resolution and execution are not established, and the exporter refuses
candidate proposals directly.

For example, after a trusted host has supplied a complete verified inventory:

```python
from assist_sentence_generator import (
    candidate_test_cases, generate_french_candidates,
    render_recognition_report, run_offline_recognition_tests,
)

batch = generate_french_candidates(
    inventory,
    inventory_complete=True,
    verified_intents=loaded_native_intents,
    area_names=verified_area_names,
    floor_names=verified_floor_names,
)
results = run_offline_recognition_tests(
    candidate_test_cases(batch.candidates),
    candidates=batch.candidates,
    name_contexts=verified_exposed_name_domains,
    areas=verified_area_names,
    floors=verified_floor_names,
)
print(render_recognition_report(results))
```

The host must supply all variables above from authoritative, reviewed
sources. Every inventory item needs `entity_id`, `domain`, `assist_names`
(including aliases) and `assist_names_verified`; candidate targets additionally
need `exposed: True` and `sensitive: False`. Climate, media-player and vacuum
candidates require `capabilities_verified: True` and a `capabilities` list;
advanced light/fan controls are emitted only for verified capabilities.
Area and floor names and aliases must be provided for collision checking.
Do not set `inventory_complete=True` when any of these facts is unknown. The
inventory and report may contain private names and should remain local.

The first supported variant is Belgian French (`fr-BE`); Home Assistant's
native path uses the language code `fr`.
Unsupported or unverified language codes are rejected by default. A caller
must pass an explicit verified language set to enable another code. The
variant does not change the native directory name.

## Safe refresh workflow

1. Select the rooms and domains before collecting or generating anything.
2. Inspect the data with `PrivacyGate`, remove secrets, then obtain explicit
   review approval.
3. Optionally anonymize locally and keep the correspondence table outside
   public exports.
4. Compare proposals with `compare_proposals`.
5. Review `render_revision`, resolve manual conflicts, and explicitly confirm
   every replacement/removal.
   Inventory completeness defaults to false; set `inventory_complete=True`
   only when the reviewed inventory is known to be complete. An incomplete
   inventory never produces removals.
6. Export to a new directory and inspect the diff.
7. Make a targeted backup, copy the file to `config/custom_sentences/<lang>/`,
   run `homeassistant.check_config`, then reload Conversation.
8. Test text recognition in Assist separately from a real voice test. No
   device action is executed by this project.

`privacy_notice` renders the destination, categories, blocked fields, and
risks that must be shown before transmission. `save_correspondence` can store
the reversible mapping as JSON, but the caller must place it in a private
location excluded from version control.

`SentenceProposal.slots` supports reviewed fixed slot constraints such as
`domain: light`. `SentenceList` supports reviewed slot lists using Home
Assistant's native `lists:` format. List values must come from the approved
inventory; the module does not infer aliases or Assist exposure.

`validate_export` parses YAML and checks basic structure and duplicate keys.
`audit_french_grammar` optionally parses templates with Hassil, compares
identical templates with the installed French catalog and checks the
documented Core 2026.12.1 slots for the intents in the existing export. It
reports exact native duplicates, missing slots, unknown lists, invalid fixed
values, unrestricted/mismatched action domains, unsafe switch actions, and
unverified scene actions, and group-scope review warnings. Light and fan
controls must be fixed to their matching domains. Other slot schemas are
explicitly unverified. The audit does not prove that handlers are loaded,
every slot is valid, exposure is
known, or semantically overlapping sentences do not exist.

`run_offline_recognition_tests` compares French native grammar with an
optional custom export and `render_recognition_report` produces a
phrase/intent/result table. Provide `name_contexts` as `(name, domain)`
pairs to exercise native templates that require entity-domain context.
Pass review-only `candidates` directly to test them in memory without exporting.
Results are offline candidates, not Home Assistant's ranked live results;
they omit some runtime metadata and cannot prove that a target is safe.

Use `diagnose_recognition` with the reported speech and transcript to identify
a nonempty mistranscription. Optional expected intent, target and execution
observations distinguish later failures; missing observations are not proof
of success. A successful configuration check or reload does not prove
recognition. `recognize_text` only performs exact synthetic matching against
proposals; it never invokes Home Assistant.

## Validation

Run:

```text
python -m unittest discover -s tests -v
```

Install the `audit` extra before running the complete suite.

For a non-executing review of the local export and the synthetic examples:

```text
python -m assist_sentence_generator audit export\custom_sentences\fr\assist+fr+be.yaml
python -m assist_sentence_generator test examples\fr_be_tests.json --export export\custom_sentences\fr\assist+fr+be.yaml
```

The audit returns exit code 1 for detected structural, slot, unsafe-action,
domain, or exact-duplicate errors and 3 when findings are limited to warnings
or unverified checks. Such warnings do not certify safety.
The test command returns 1 for unmatched, ambiguous or duplicate cases. Both
commands return 2 for invalid input. The supplied names are synthetic and
neither command sends anything to Home Assistant or executes actions.

The tests use synthetic data and cover privacy rejection, local
anonymization/restoration, scope selection, refresh refusal, incomplete
inventories, non-overwriting native export, sensitive actions, and diagnostic
classification.

See [TEST-MATRIX.md](TEST-MATRIX.md) for the distinction between synthetic
validation, text recognition, and real voice/action tests.

See [HOST-INTEGRATION.md](HOST-INTEGRATION.md) for the required MCP/LLM host
sequence and the currently unavailable Home Assistant operations.

## Plan status

| Plan area | Status |
| --- | --- |
| Privacy review and local anonymization | Implemented and tested |
| Scoped inventory and traceability | Implemented and tested |
| LLM proposal boundary | Implemented as a host adapter contract |
| Native YAML export, slots, backup/restore instructions | Implemented and tested |
| Synthetic refresh, conflict, incomplete-inventory and recognition tests | Implemented with the audit extra |
| MCP inventory | Read-only checks performed, but complete inventory is unavailable |
| Assist exposure and real sentence recognition | Not exposed by available MCP tools |
| Voice test and real action test | Must be performed separately by the user |
| HA configuration check/reload | No corresponding MCP operations available |
The last rows are not treated as successful results. See
[TEST-MATRIX.md](TEST-MATRIX.md) for the required external verification.

## Limitations

- MCP capabilities and Assist exposure are not inferred from entity
  visibility. Exposure must be verified by an authorized means and is never
  changed automatically.
- Switches are always excluded from generated command candidates; unscoped
  turn-on/off actions, switch actions and unverified scene actions cannot be
  exported. The library does not collect a complete installation, and its
  candidate generator does not certify targeting or resolve semantic
  collisions. Review actual targets and the active configuration before
  using any candidate.
- Candidate support is intentionally finite. Scenes remain excluded because
  their effects are not inspected; to-do changes need reviewed list-item
  values. Other domains are reported as unsupported rather than silently
  treated as covered.
- Native intents are preferred, but this module does not claim that a
  particular intent or slot is available on a user's Home Assistant version.
- `intent_script` generation is outside the default path. Targets must be
  explicitly authorized and sensitive effects require a separate opt-in.
- Installation remains a reviewed copy/backup/reload procedure; no generic
  file-write MCP capability is assumed.
- A read-only check may verify that native Home Assistant actions exist, but
  that does not verify entity exposure, sentence recognition, or action
  execution.

## License

This project is distributed under the MIT License; see [LICENSE](LICENSE).
