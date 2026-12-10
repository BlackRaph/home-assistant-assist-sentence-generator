---
name: home-assistant-assist-sentence-generator
description: Propose and review native Home Assistant Assist sentences with privacy, conflict, and installation safeguards.
---

# Home Assistant Assist Sentence Generator

Use [README.md](README.md) for the complete workflow and limitations.

## Required behavior

- Do not call Home Assistant MCP tools to collect private configuration before
  showing the user the destination, categories, and risks.
- Because the current MCP interface does not enforce that gate, stop and ask
  for a reviewed/sanitized inventory rather than claiming that MCP output was
  anonymized.
- Select rooms and domains before processing. Never process excluded items.
- Prefer verified native intents, names, aliases, areas, and exposure status.
  Do not infer Assist exposure from MCP visibility.
- Exclude locks, alarms, and other sensitive actions by default.
- Do not replace or remove existing sentences without explicit confirmation.
  Treat an incomplete inventory as unable to prove obsolescence.
- Preserve manual changes and report conflicts instead of silently choosing a
  generated result.
- Export only native `custom_sentences/<language>/` YAML. Never overwrite an
  existing file without an explicit reviewed decision.
- Provide targeted backup, `homeassistant.check_config`, Conversation reload,
  restoration, and separate text-recognition/voice-test instructions.

## Implementation entry points

- `PrivacyGate`: inspect and explicitly approve payloads.
- `anonymize` / `restore`: local reversible substitution.
- `select_inventory`: scope filtering.
- `build_generation_request`: reviewed boundary for a future LLM adapter.
- `generate_proposals`: host-supplied adapter with output safety checks.
- `compare_proposals` / `approve_destructive_changes`: safe refreshes.
- `export_sentences`: native non-overwriting YAML.
- `diagnose_recognition`: transcription versus recognition diagnosis.
- `validate_intent_script`: explicit target authorization and sensitive-action
  guard.
