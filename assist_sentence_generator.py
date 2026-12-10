"""Privacy-first helpers for reviewing and exporting Home Assistant Assist sentences.

The module deliberately does not call Home Assistant or an LLM. Callers must
provide a reviewed, sanitized inventory and proposals explicitly.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import json
import hashlib
from pathlib import Path
import re
from types import MappingProxyType
from typing import Any, Iterable, Mapping, Protocol


class WorkflowError(ValueError):
    """Raised when a workflow safety invariant is not satisfied."""


SENSITIVE_KEY_RE = re.compile(
    r"(password|passwd|secret|token|api[_-]?key|credential|private[_-]?key)",
    re.IGNORECASE,
)
SENSITIVE_VALUE_RE = re.compile(
    r"(?:Bearer\s+|sk-|gh[pousr]_|eyJ[\w-]+\.)[\w./+=-]+",
    re.IGNORECASE,
)
ENTITY_ID_RE = re.compile(r"^[a-z0-9_]+\.[a-z0-9_]+$")
LANGUAGE_RE = re.compile(r"^[a-z]{2,3}(?:-[A-Z][a-z]{2})?$")
INTENT_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*$")


@dataclass(frozen=True)
class PrivacyReport:
    destination: str
    categories: tuple[str, ...]
    risks: tuple[str, ...]
    blocked_fields: tuple[str, ...]
    payload_digest: str
    reviewed: bool = False
    anonymized: bool = False

    @property
    def safe_to_transmit(self) -> bool:
        return self.reviewed and not self.blocked_fields


@dataclass
class PrivacyGate:
    """Require an explicit review before data can be sent to a model."""

    destination: str
    categories: tuple[str, ...] = ("entity names", "areas", "domains", "capabilities")
    _report: PrivacyReport | None = field(default=None, init=False)

    def inspect(self, payload: Any) -> PrivacyReport:
        blocked: list[str] = []

        def walk(value: Any, path: str) -> None:
            if isinstance(value, Mapping):
                for key, child in value.items():
                    child_path = f"{path}.{key}" if path else str(key)
                    if SENSITIVE_KEY_RE.search(str(key)):
                        blocked.append(child_path)
                    walk(child, child_path)
            elif isinstance(value, (list, tuple)):
                for index, child in enumerate(value):
                    walk(child, f"{path}[{index}]")
            elif isinstance(value, str) and SENSITIVE_VALUE_RE.search(value):
                blocked.append(path or "<value>")

        walk(payload, "")
        risks = (
            "Entity names and area names may identify people or a home.",
            "MCP results arrive in the model context before this gate can review them.",
            "Anonymization is reversible locally, not a guarantee against every leak.",
        )
        self._report = PrivacyReport(
            destination=self.destination,
            categories=self.categories,
            risks=risks,
            blocked_fields=tuple(sorted(set(blocked))),
            payload_digest=_payload_digest(payload),
        )
        return self._report

    def approve(self, *, reviewed: bool, anonymized: bool = False) -> PrivacyReport:
        if self._report is None:
            raise WorkflowError("inspect() must run before approval")
        if not reviewed:
            raise WorkflowError("Explicit privacy review is required")
        if self._report.blocked_fields:
            raise WorkflowError(
                "Secrets or sensitive fields must be removed before transmission: "
                + ", ".join(self._report.blocked_fields)
            )
        self._report = PrivacyReport(
            destination=self._report.destination,
            categories=self._report.categories,
            risks=self._report.risks,
            blocked_fields=(),
            payload_digest=self._report.payload_digest,
            reviewed=True,
            anonymized=anonymized,
        )
        return self._report

    def require_approved(self, payload: Any | None = None) -> PrivacyReport:
        if self._report is None or not self._report.safe_to_transmit:
            raise WorkflowError("Payload has not passed the explicit privacy review")
        if payload is not None and _payload_digest(payload) != self._report.payload_digest:
            raise WorkflowError("The reviewed payload differs from the payload being transmitted")
        return self._report


def _payload_digest(payload: Any) -> str:
    encoded = json.dumps(payload, ensure_ascii=False, sort_keys=True, default=str)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def privacy_notice(report: PrivacyReport) -> str:
    """Render the information that must be shown before model transmission."""

    categories = ", ".join(report.categories) or "none"
    risks = "\n".join(f"- {risk}" for risk in report.risks)
    blocked = ", ".join(report.blocked_fields) or "none"
    return (
        f"Destination: {report.destination}\n"
        f"Categories: {categories}\n"
        f"Blocked fields: {blocked}\n"
        f"Risks:\n{risks}\n"
        "Transmission requires explicit user review."
    )


@dataclass(frozen=True)
class AnonymizedPayload:
    payload: Any
    correspondence: Mapping[str, str]


def anonymize(payload: Any) -> AnonymizedPayload:
    """Replace names and entity IDs while keeping a local reversible mapping."""

    correspondence: dict[str, str] = {}
    counters = {"entity": 0, "name": 0}

    def replacement(value: str) -> str:
        if ENTITY_ID_RE.match(value):
            kind = "entity"
        elif len(value) >= 2 and any(char.isalpha() for char in value):
            kind = "name"
        else:
            return value
        if value not in correspondence:
            counters[kind] += 1
            correspondence[value] = f"<{kind}_{counters[kind]}>"
        return correspondence[value]

    def walk(value: Any) -> Any:
        if isinstance(value, Mapping):
            return {key: walk(child) for key, child in value.items()}
        if isinstance(value, list):
            return [walk(child) for child in value]
        if isinstance(value, tuple):
            return tuple(walk(child) for child in value)
        if isinstance(value, str):
            return replacement(value)
        return value

    return AnonymizedPayload(walk(payload), correspondence)


def restore(payload: Any, correspondence: Mapping[str, str]) -> Any:
    reverse = {masked: original for original, masked in correspondence.items()}

    def walk(value: Any) -> Any:
        if isinstance(value, Mapping):
            return {key: walk(child) for key, child in value.items()}
        if isinstance(value, list):
            return [walk(child) for child in value]
        if isinstance(value, tuple):
            return tuple(walk(child) for child in value)
        if isinstance(value, str):
            for masked in sorted(reverse, key=len, reverse=True):
                value = value.replace(masked, reverse[masked])
        return value

    return walk(payload)


def select_inventory(
    inventory: Iterable[Mapping[str, Any]],
    *,
    areas: set[str] | None = None,
    domains: set[str] | None = None,
) -> list[dict[str, Any]]:
    """Select the requested scope before any generation work occurs."""

    selected: list[dict[str, Any]] = []
    for item in inventory:
        item_area = item.get("area")
        item_domain = item.get("domain")
        if areas is not None and item_area not in areas:
            continue
        if domains is not None and item_domain not in domains:
            continue
        selected.append(dict(item))
    return selected


@dataclass(frozen=True)
class SentenceList:
    """A reviewed Home Assistant sentence list used by a slot."""

    name: str
    values: tuple[tuple[str, str], ...]

    def __post_init__(self) -> None:
        if not INTENT_RE.fullmatch(self.name):
            raise WorkflowError(f"Invalid sentence list name: {self.name}")
        if not self.values:
            raise WorkflowError(f"Sentence list is empty: {self.name}")
        inputs = [value_in for value_in, _ in self.values]
        if any(not value_in or not value_out for value_in, value_out in self.values):
            raise WorkflowError(f"Sentence list contains an empty value: {self.name}")
        if len(inputs) != len(set(inputs)):
            raise WorkflowError(f"Sentence list contains duplicate inputs: {self.name}")


@dataclass(frozen=True)
class SentenceProposal:
    intent: str
    sentences: tuple[str, ...]
    source: str = "generated"
    sensitive: bool = False
    lists: tuple[SentenceList, ...] = ()
    slots: Mapping[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not isinstance(self.slots, Mapping):
            raise WorkflowError("Sentence slots must be a mapping")
        slots = dict(self.slots)
        if any(
            not isinstance(name, str) or not INTENT_RE.fullmatch(name)
            for name in slots
        ):
            raise WorkflowError("Sentence slot names must be valid identifiers")
        if any(not isinstance(value, str) or not value for value in slots.values()):
            raise WorkflowError("Sentence slot values must be non-empty strings")
        object.__setattr__(self, "slots", MappingProxyType(dict(sorted(slots.items()))))


@dataclass(frozen=True)
class GenerationRequest:
    """Reviewed, bounded input for an external LLM adapter."""

    language: str
    variant: str
    inventory: tuple[Mapping[str, Any], ...]
    existing: tuple[SentenceProposal, ...]
    native_intents: tuple[str, ...]
    sensitive_actions_allowed: bool = False


class ProposalGenerator(Protocol):
    """Host-provided LLM boundary; this module never selects a provider."""

    def __call__(self, request: GenerationRequest) -> Iterable[SentenceProposal]:
        ...


def build_generation_request(
    *,
    gate: PrivacyGate,
    language: str,
    variant: str,
    inventory: Iterable[Mapping[str, Any]],
    existing: Iterable[SentenceProposal] = (),
    native_intents: Iterable[str] = (),
    sensitive_actions_allowed: bool = False,
) -> GenerationRequest:
    """Build the only payload shape that an LLM adapter should transmit."""

    if not LANGUAGE_RE.fullmatch(language):
        raise WorkflowError(f"Unsupported Home Assistant language code: {language}")
    if not variant or len(variant) > 32:
        raise WorkflowError("A short configured language variant is required")
    selected_inventory_raw = tuple(dict(item) for item in inventory)
    if any(item.get("sensitive") for item in selected_inventory_raw):
        raise WorkflowError("Sensitive inventory items must be excluded before generation")
    selected_existing = tuple(existing)
    selected_native_intents = tuple(native_intents)
    gate.require_approved(
        {
            "language": language,
            "variant": variant,
            "inventory": selected_inventory_raw,
            "existing": [_proposal_payload(item) for item in selected_existing],
            "native_intents": selected_native_intents,
            "sensitive_actions_allowed": sensitive_actions_allowed,
        }
    )
    return GenerationRequest(
        language=language,
        variant=variant,
        inventory=tuple(_freeze(item) for item in selected_inventory_raw),
        existing=selected_existing,
        native_intents=selected_native_intents,
        sensitive_actions_allowed=sensitive_actions_allowed,
    )


def generate_proposals(
    request: GenerationRequest,
    generator: ProposalGenerator,
) -> tuple[SentenceProposal, ...]:
    """Run a host-supplied generator and enforce output safety invariants."""

    proposals = tuple(generator(request))
    for proposal in proposals:
        if not INTENT_RE.fullmatch(proposal.intent):
            raise WorkflowError(f"Generator returned invalid intent: {proposal.intent}")
        if proposal.sensitive and not request.sensitive_actions_allowed:
            raise WorkflowError(
                f"Generator returned a sensitive action without opt-in: {proposal.intent}"
            )
        if not proposal.sentences:
            raise WorkflowError(f"Generator returned an empty proposal: {proposal.intent}")
    return proposals


@dataclass(frozen=True)
class Revision:
    added: tuple[SentenceProposal, ...]
    kept: tuple[SentenceProposal, ...]
    changed: tuple[tuple[SentenceProposal, SentenceProposal], ...]
    removal_candidates: tuple[SentenceProposal, ...]
    conflicts: tuple[str, ...] = ()
    inventory_complete: bool = False


def compare_proposals(
    existing: Iterable[SentenceProposal],
    proposed: Iterable[SentenceProposal],
    *,
    inventory_complete: bool = False,
) -> Revision:
    old_groups = _group_proposals(existing)
    new_groups = _group_proposals(proposed)
    added: list[SentenceProposal] = []
    kept: list[SentenceProposal] = []
    changed: list[tuple[SentenceProposal, SentenceProposal]] = []
    removals: list[SentenceProposal] = []
    conflicts: list[str] = []
    for intent in sorted(set(old_groups) | set(new_groups)):
        old_items = old_groups.get(intent, [])
        new_items = new_groups.get(intent, [])
        old_signatures = [_proposal_signature(item) for item in old_items]
        new_signatures = [_proposal_signature(item) for item in new_items]
        if old_signatures == new_signatures:
            kept.extend(new_items)
            continue
        if not old_items:
            added.extend(new_items)
            continue
        if not new_items:
            if inventory_complete:
                removals.extend(old_items)
            continue
        for index in range(max(len(old_items), len(new_items))):
            old_item = old_items[index] if index < len(old_items) else None
            new_item = new_items[index] if index < len(new_items) else None
            if old_item is None:
                added.append(new_item)
            elif new_item is None:
                if inventory_complete:
                    removals.append(old_item)
            elif _proposal_signature(old_item) == _proposal_signature(new_item):
                kept.append(new_item)
            else:
                changed.append((old_item, new_item))
                if old_item.source == "manual":
                    conflicts.append(intent)
    return Revision(
        added=tuple(added),
        kept=tuple(kept),
        changed=tuple(changed),
        removal_candidates=tuple(removals),
        conflicts=tuple(sorted(set(conflicts))),
        inventory_complete=inventory_complete,
    )


def _group_proposals(
    proposals: Iterable[SentenceProposal],
) -> dict[str, list[SentenceProposal]]:
    grouped: dict[str, list[SentenceProposal]] = {}
    for proposal in proposals:
        grouped.setdefault(proposal.intent, []).append(proposal)
    return grouped


def _proposal_signature(proposal: SentenceProposal) -> tuple[Any, ...]:
    return (
        proposal.sentences,
        proposal.sensitive,
        tuple(proposal.slots.items()),
        tuple(
            (sentence_list.name, sentence_list.values)
            for sentence_list in proposal.lists
        ),
    )


def _freeze(value: Any) -> Any:
    if isinstance(value, Mapping):
        return MappingProxyType({key: _freeze(child) for key, child in value.items()})
    if isinstance(value, list):
        return tuple(_freeze(child) for child in value)
    if isinstance(value, tuple):
        return tuple(_freeze(child) for child in value)
    return value


def approve_destructive_changes(revision: Revision, *, confirmed: bool) -> None:
    if (revision.removal_candidates or revision.changed) and not confirmed:
        raise WorkflowError("Removal or replacement requires explicit confirmation")
    if revision.conflicts:
        raise WorkflowError("Manual conflicts must be resolved before export")
    if not revision.inventory_complete and revision.removal_candidates:
        raise WorkflowError("Incomplete inventories cannot produce removals")


def render_revision(revision: Revision) -> str:
    """Render a review report; it never approves or applies changes."""

    lines = [
        "Revision report",
        f"inventory_complete: {str(revision.inventory_complete).lower()}",
        "added:",
    ]
    lines.extend(f"- {_render_proposal(item)}" for item in revision.added)
    lines.append("kept:")
    lines.extend(f"- {_render_proposal(item)}" for item in revision.kept)
    lines.append("changed:")
    for old, new in revision.changed:
        old_slots = f" slots={dict(old.slots)}" if old.slots else ""
        new_slots = f" slots={dict(new.slots)}" if new.slots else ""
        lines.append(
            f"- {old.intent}: {old.sentences}{old_slots} -> "
            f"{new.sentences}{new_slots}"
        )
    lines.append("removal_candidates:")
    lines.extend(f"- {_render_proposal(item)}" for item in revision.removal_candidates)
    lines.append("conflicts:")
    lines.extend(f"- {intent}" for intent in revision.conflicts)
    if revision.removal_candidates or revision.changed:
        lines.append("confirmation_required: true")
    else:
        lines.append("confirmation_required: false")
    return "\n".join(lines) + "\n"


def _render_proposal(proposal: SentenceProposal) -> str:
    slots = f" slots={dict(proposal.slots)}" if proposal.slots else ""
    return f"{proposal.intent}: {', '.join(proposal.sentences)}{slots}"


def export_sentences(
    output_dir: Path,
    language: str,
    proposals: Iterable[SentenceProposal],
    *,
    filename: str = "assist_sentence_generator.yaml",
    overwrite: bool = False,
    supported_languages: Iterable[str] = ("fr",),
) -> Path:
    """Write native custom_sentences YAML without overwriting existing files."""

    supported = set(supported_languages)
    if language not in supported or not LANGUAGE_RE.fullmatch(language):
        raise WorkflowError(
            f"Unsupported or unverified Home Assistant language code: {language}"
        )
    if Path(filename).name != filename or not filename.endswith((".yaml", ".yml")):
        raise WorkflowError("filename must be a YAML file name without path components")
    destination = output_dir / "custom_sentences" / language / filename
    if destination.exists() and not overwrite:
        raise WorkflowError(f"Refusing to overwrite existing export: {destination}")
    grouped: dict[str, dict[tuple[tuple[str, str], ...], list[str]]] = {}
    lists: dict[str, SentenceList] = {}
    for proposal in proposals:
        if not INTENT_RE.fullmatch(proposal.intent):
            raise WorkflowError(f"Invalid Home Assistant intent name: {proposal.intent}")
        if proposal.sensitive:
            raise WorkflowError(f"Sensitive action excluded by default: {proposal.intent}")
        if not proposal.sentences:
            raise WorkflowError(f"Proposal has no sentences: {proposal.intent}")
        slot_key = tuple(proposal.slots.items())
        grouped.setdefault(proposal.intent, {}).setdefault(slot_key, []).extend(
            proposal.sentences
        )
        for sentence_list in proposal.lists:
            if not INTENT_RE.fullmatch(sentence_list.name):
                raise WorkflowError(f"Invalid sentence list name: {sentence_list.name}")
            if sentence_list.name in lists and lists[sentence_list.name] != sentence_list:
                raise WorkflowError(f"Conflicting sentence list: {sentence_list.name}")
            lists[sentence_list.name] = sentence_list
    lines = [f"language: {language}", "intents:"]
    for intent in sorted(grouped):
        lines.extend([f"  {intent}:", "    data:"])
        for slot_key in sorted(grouped[intent]):
            lines.append("      - sentences:")
            for sentence in grouped[intent][slot_key]:
                lines.append(f"          - {_yaml_string(sentence)}")
            if slot_key:
                lines.append("        slots:")
                for name, value in slot_key:
                    lines.append(f"          {name}: {_yaml_string(value)}")
    if lists:
        lines.append("lists:")
        for name in sorted(lists):
            lines.extend([f"  {name}:", "    values:"])
            for value_in, value_out in lists[name].values:
                lines.extend(
                    [
                        f"      - in: {_yaml_string(value_in)}",
                        f"        out: {_yaml_string(value_out)}",
                    ]
                )
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    return destination


def validate_export(path: Path, *, language: str) -> None:
    """Perform dependency-free structural checks on an exported sentence file."""

    if not path.is_file():
        raise WorkflowError(f"Export file does not exist: {path}")
    content = path.read_text(encoding="utf-8")
    if "\t" in content:
        raise WorkflowError("Export must not contain YAML tabs")
    expected_header = f"language: {language}\nintents:\n"
    if not content.startswith(expected_header):
        raise WorkflowError("Export must start with language and intents")
    if "    data:\n      - sentences:\n" not in content:
        raise WorkflowError("Export contains no native sentence data blocks")
    sentence_lines = [
        line for line in content.splitlines() if line.startswith("          - ")
    ]
    if not sentence_lines:
        raise WorkflowError("Export contains no sentences")
    for line in sentence_lines:
        value = line.removeprefix("          - ")
        if len(value) < 2 or not (value.startswith('"') and value.endswith('"')):
            raise WorkflowError("Sentence values must be quoted YAML strings")
    if "lists:" in content:
        if "    values:\n" not in content:
            raise WorkflowError("Sentence lists must contain values blocks")
        list_lines = [
            line for line in content.splitlines() if line.startswith("      - in: ")
        ]
        if not list_lines:
            raise WorkflowError("Sentence lists contain no values")
        for line in list_lines:
            value = line.removeprefix("      - in: ")
            if not (value.startswith('"') and value.endswith('"')):
                raise WorkflowError("List inputs must be quoted YAML strings")
        out_lines = [
            line for line in content.splitlines() if line.startswith("        out: ")
        ]
        if len(out_lines) != len(list_lines):
            raise WorkflowError("Each list input must have one output")


def save_correspondence(path: Path, correspondence: Mapping[str, str]) -> None:
    """Save reversible mappings only to a caller-selected private location."""

    if path.suffix.lower() != ".json":
        raise WorkflowError("Correspondence tables must use a JSON file")
    if not correspondence:
        raise WorkflowError("Refusing to save an empty correspondence table")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(dict(correspondence), ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )


def _yaml_string(value: str) -> str:
    return json.dumps(value, ensure_ascii=False)


def _proposal_payload(proposal: SentenceProposal) -> dict[str, Any]:
    return {
        "intent": proposal.intent,
        "sentences": proposal.sentences,
        "source": proposal.source,
        "sensitive": proposal.sensitive,
        "slots": dict(proposal.slots),
        "lists": [
            {"name": sentence_list.name, "values": sentence_list.values}
            for sentence_list in proposal.lists
        ],
    }


def installation_instructions(language: str, filename: str) -> str:
    return f"""# Installation

1. Make a targeted backup of `config/custom_sentences/{language}/{filename}` (or confirm it does not exist).
2. Copy the generated file to `config/custom_sentences/{language}/{filename}` using Samba or File editor.
3. Run `homeassistant.check_config`; do not reload if validation fails.
4. Reload Conversation (`conversation.reload`) and test text recognition in Assist.
5. Restore the targeted backup if validation or recognition fails.

This export does not install `intent_script` entries and never executes device actions.
"""


def diagnose_recognition(*, transcript: str | None, recognized_intent: str | None) -> str:
    if not transcript:
        return "transcription_failure: no transcript was provided; investigate the speech pipeline."
    if not recognized_intent:
        return "recognition_failure: text exists but Assist did not match an intent."
    return "recognized: Assist returned an intent; action execution was not tested."


def recognize_text(
    transcript: str,
    proposals: Iterable[SentenceProposal],
) -> str | None:
    """Match synthetic text without executing an intent or device action."""

    normalized = " ".join(transcript.casefold().split())
    if not normalized:
        return None
    matches = {
        proposal.intent
        for proposal in proposals
        if any(" ".join(sentence.casefold().split()) == normalized for sentence in proposal.sentences)
    }
    if len(matches) != 1:
        return None
    return next(iter(matches))


def coverage_report(
    verified_native: Iterable[str],
    proposed: Iterable[str],
    unverifiable: Iterable[str],
) -> dict[str, tuple[str, ...]]:
    return {
        "verified_native": tuple(verified_native),
        "newly_proposed": tuple(proposed),
        "not_verified": tuple(unverifiable),
    }


def validate_intent_script(targets: Iterable[Mapping[str, Any]]) -> None:
    """Reject custom actions whose target authorization/effect is unknown."""

    for target in targets:
        if target.get("authorized") is not True:
            raise WorkflowError(
                f"intent_script target is not explicitly authorized: {target.get('entity_id', '<unknown>')}"
            )
        if target.get("effect") in {"lock", "unlock", "arm", "disarm", "alarm"}:
            raise WorkflowError("Sensitive intent_script actions require a separate explicit opt-in")


def trace_record(
    proposal: SentenceProposal,
    *,
    inventory_reference: str,
    manually_modified: bool = False,
) -> dict[str, Any]:
    return {
        "intent": proposal.intent,
        "sentences": list(proposal.sentences),
        "source": proposal.source,
        "inventory_reference": inventory_reference,
        "manually_modified": manually_modified,
    }
