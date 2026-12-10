# Plan - Home Assistant Assist Sentence Generator

## Objective

Build a reusable VS Code/Copilot skill that proposes, reviews, and exports
Home Assistant Assist sentences. Belgian French is the initial use case. The
output targets only Home Assistant's native `custom_sentences/<language>/`
format.

## Plan status

| Area | Status |
| --- | --- |
| Privacy and local anonymization | Implemented and tested |
| Scope selection | Implemented and tested |
| LLM contract and payload control | Implemented and tested |
| Review, conflicts, removals, and traceability | Implemented and tested |
| Native YAML export, static slots, reviewed lists, and restoration | Implemented and tested |
| Synthetic tests | 25 passing |
| MCP/LLM documentation | Implemented |
| Standalone project | Separate from the NetAlertX repository |
| License | MIT |
| Complete Home Assistant inventory | Cannot be verified with the available tools |
| Assist exposure | Not accessible or verifiable |
| Real Assist text recognition | Not accessible |
| Voice test | Not performed |
| Home Assistant config check/reload | The required MCP operations are unavailable |
| GitHub publication | Not completed; repository metadata and permissions are unavailable |

## Security requirements

1. Show the destination, data categories, and risks before any transmission.
2. Reject secrets and sensitive data; offer local anonymization.
3. Ensure the digest of the approved payload exactly matches the payload sent
   to the generator.
4. Never infer Assist exposure from MCP visibility.
5. Exclude locks, alarms, and other sensitive actions by default.
6. Never remove or replace sentences without explicit confirmation.
7. An incomplete collection never proves that a sentence is obsolete.
8. Never execute a Home Assistant action during recognition tests.

## Inputs and outputs

Inputs:

- A Home Assistant inventory collected by an authorized host and reviewed or
  anonymized.
- Existing sentences and known manual changes.
- A verified Home Assistant language code.
- The selected language variant.
- The approved areas and domains.
- A list of native intents that have actually been verified.

Outputs:

- Privacy report.
- Proposals and a review report.
- Non-destructive native YAML export.
- Backup, copy, check, reload, and restoration instructions.
- A matrix distinguishing syntax, text recognition, voice, and action testing.
- Coverage report: verified native, newly proposed, and unverifiable.

## Target workflow

1. Select areas and domains before collecting data.
2. Show the privacy review and obtain explicit approval.
3. Collect only approved, read-only data.
4. Filter out secrets, sensitive data, and excluded items.
5. Anonymize locally if needed and keep the correspondence table out of public
   exports.
6. Build the exact, immutable, approved payload.
7. Use only verified native intents; propose an `intent_script` only when
   necessary.
8. Generate sentences through an LLM adapter supplied by the host.
9. Compare additions, retained sentences, changes, duplicates, slots, and
   removals.
10. Resolve manual conflicts and require confirmation for destructive changes.
11. Export to a new directory and validate the YAML structure.
12. Apply manually after a targeted backup, configuration check, and reload;
    then test text recognition in Assist. Test voice separately.
13. Document limitations and publish synthetic examples only.

## Validation

Completed local validation:

- First export and refusal to overwrite.
- YAML with quotes, line breaks, and slot lists.
- Unverified language.
- Additions, retained sentences, changes, and duplicates.
- Static slot changes and domain-constrained native YAML blocks.
- Refusal to remove sentences.
- Manual conflicts.
- Incomplete inventory defaults to removal-safe behavior.
- Anonymization and restoration within sentences.
- Payload immutability.
- Sensitive actions and unauthorized `intent_script` targets.
- Transcription versus recognition diagnostics.
- Synthetic text recognition without actions.

External validation to perform if the required tools and permissions become
available:

- `homeassistant.check_config`.
- Reload Conversation.
- Test text in Assist.
- Verify Assist exposure.
- Perform a voice test without dangerous effects.
- Final review of public files and GitHub publication.

## Installation and restoration

The target path for Belgian French is `config/custom_sentences/fr/`.
Installation must remain manual and reviewed:

1. Make a targeted backup.
2. Copy the generated file.
3. Check the configuration.
4. Reload Conversation.
5. Test text recognition.
6. Restore the targeted backup if needed.

A ZIP archive is not a one-click Home Assistant OS installation.

## Open decisions

- LLM provider/adapter for the host environment.
- An authorized way to verify Assist exposure.
- Availability of the required config-check and reload operations.
- GitHub repository metadata, permissions, and publication.

## Resume rule

Read `RESUME-SESSION.md`, verify the host limitations, and never collect
private configuration or publish files before completing the corresponding
privacy review.
