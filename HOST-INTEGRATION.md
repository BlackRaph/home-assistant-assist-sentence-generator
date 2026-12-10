# Host integration contract

This repository deliberately contains no Home Assistant token, provider SDK,
network client, or MCP transport. The VS Code/Copilot host is responsible for
connecting tools to the pure Python workflow.

## Required sequence

1. Ask the user for the allowed rooms and domains.
2. Show the exact destination, data categories, and risks.
3. If the host's MCP result would arrive in the model context before review,
   state that limitation and obtain explicit confirmation.
4. Collect only read-only data that the user approved. Do not treat entity
   visibility as Assist exposure.
5. Remove secrets and sensitive fields. Optionally call `anonymize` and keep
   its correspondence table in a private, ignored location.
6. Call `PrivacyGate.inspect`, display `privacy_notice`, and require
   `PrivacyGate.approve(reviewed=True, anonymized=...)`.
7. Filter the reviewed inventory with `select_inventory`.
8. Build a `GenerationRequest` and pass it to the host's LLM adapter through
   `generate_proposals`.
9. Compare the returned proposals with the known sentences and display
   `render_revision`.
10. Obtain explicit confirmation before replacements or removals, then export
    to a new directory and call `validate_export`.

## Required host guarantees

- The adapter must not execute Home Assistant actions.
- The adapter must not write Home Assistant configuration.
- Sensitive actions remain disabled unless the user separately opts in and
  every target is authorized with `validate_intent_script`.
- A failed, partial, or unavailable inventory must be marked incomplete.
- The host must not claim text recognition, voice recognition, exposure, or
  action success from an export or configuration reload alone.

## Current MCP limitation

The available Home Assistant MCP tools provide read-only context and action
metadata, but no generic conversation-text processing endpoint, no generic
file-write endpoint, and no `homeassistant.check_config`/`conversation.reload`
operation exposed to this workflow. The host must report those checks as
unavailable rather than simulate them.
