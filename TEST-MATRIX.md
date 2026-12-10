# Validation matrix

The project must not present a local result as proof that Assist recognized a
command or executed an action.

| Scenario | Current validation | Required real-instance validation |
| --- | --- | --- |
| First export | Covered with synthetic proposals and non-overwrite check | Run `homeassistant.check_config`, reload Conversation, then test text in Assist |
| Refresh with refused removal | Covered by `compare_proposals` and `approve_destructive_changes` | Review the generated diff against the target file |
| Manual conflict | Covered; export is blocked | Resolve the conflict manually and repeat validation |
| Incomplete inventory | Covered; completeness defaults to false and no removals are produced unless explicitly marked complete | Obtain a complete authorized inventory before setting `inventory_complete=True` |
| Static slot constraints | Covered; export keeps different slot mappings in separate native intent data blocks, and refresh detects slot changes | Verify that Assist resolves the intended domain and exposed entities |
| Secret detection | Covered by `PrivacyGate` | Confirm the reviewed payload contains no private data |
| Local anonymization | Covered with reversible synthetic values | Keep correspondence outside public exports |
| Native intent preference | Prefer native intents, but their availability is not asserted by synthetic tests | Verify exact intent, entity, area, alias, and slot behavior in Assist |
| Assist exposure | Not verified by this project; never inferred from entity visibility | Verify exposure through an authorized HA mechanism |
| Transcription failure | Classified when no transcript exists or supplied speech differs from it | Inspect the speech-to-text pipeline |
| Recognition failure | Classified when transcript has no intent; exact synthetic matching is tested locally without actions | Test the exact text in Assist |
| Target or execution failure | Classified when independently observed outcomes are supplied | Check targets and action outcome separately |
| YAML and offline grammar | YAML parser and optional version-pinned Hassil template audit | Does not establish live handlers, exposure, target safety or all semantic conflicts |
| Offline phrase report | Hassil runs native and optional custom grammar with supplied name/domain contexts; ambiguous candidates are reported | Verify live ranking, exposure, selected target and action separately |
| Candidate generation | Synthetic complete inventories exercise explicit switches, exposure, capabilities and name collisions; candidates cannot be exported directly | Collect and verify real exposure and names, then review live targets and semantic conflicts |
| Sensitive action | Blocked by default | Require separate explicit opt-in and safe test target |
| Voice behavior | Not tested | Perform a separate agreed voice test; no action is implied by text success |

## Real-instance validation

The test suite uses synthetic fixtures. It does not certify availability of
native intents, entity exposure, real sentence recognition, or voice behavior
on any Home Assistant instance. Validate those separately before relying on
an export.
