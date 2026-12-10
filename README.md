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

The module is intentionally dependency-free:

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
`overwrite=True` is explicitly supplied after review. Fixed `slots` are
preserved in separate data blocks, so a sentence can constrain an intent to
a domain without merging it with less restricted sentences for the same
intent.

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

Use `diagnose_recognition` to distinguish a missing speech transcript from a
transcript that Assist did not recognize. A successful configuration check or
reload does not prove recognition. `recognize_text` only performs exact
synthetic matching against proposals; it never invokes Home Assistant.

## Validation

Run:

```text
python -m unittest discover -s tests -v
```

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
| Synthetic refresh, conflict, incomplete-inventory and recognition tests | Implemented; 25 tests pass |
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
