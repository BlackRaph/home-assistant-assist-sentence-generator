import tempfile
import unittest
from pathlib import Path

from assist_sentence_generator import (
    PrivacyGate,
    SentenceList,
    SentenceProposal,
    WorkflowError,
    anonymize,
    approve_destructive_changes,
    build_generation_request,
    compare_proposals,
    diagnose_recognition,
    export_sentences,
    generate_proposals,
    recognize_text,
    render_revision,
    restore,
    save_correspondence,
    select_inventory,
    validate_export,
    validate_intent_script,
)


class WorkflowTests(unittest.TestCase):
    def test_privacy_gate_requires_review_and_rejects_secret(self):
        gate = PrivacyGate("Copilot model")
        report = gate.inspect({"entities": [{"name": "Kitchen", "api_token": "secret"}]})
        self.assertEqual(report.blocked_fields, ("entities[0].api_token",))
        with self.assertRaises(WorkflowError):
            gate.approve(reviewed=True)
        with self.assertRaises(WorkflowError):
            gate.require_approved()

    def test_anonymization_is_reversible(self):
        payload = {"entity": "light.kitchen", "name": "Kitchen"}
        masked = anonymize(payload)
        self.assertNotEqual(masked.payload, payload)
        self.assertEqual(restore(masked.payload, masked.correspondence), payload)
        self.assertEqual(
            restore({"sentence": "allume <entity_1> maintenant"}, masked.correspondence),
            {"sentence": "allume light.kitchen maintenant"},
        )

    def test_scope_is_selected_before_generation(self):
        inventory = [
            {"entity_id": "light.kitchen", "area": "kitchen", "domain": "light"},
            {"entity_id": "lock.front", "area": "entry", "domain": "lock"},
        ]
        self.assertEqual(
            select_inventory(inventory, areas={"kitchen"}, domains={"light"})[0]["entity_id"],
            "light.kitchen",
        )

    def test_refresh_refuses_removal_and_manual_conflict(self):
        old = [SentenceProposal("HassTurnOn", ("allume la cuisine",), source="manual")]
        new = [SentenceProposal("HassTurnOn", ("éclaire la cuisine",), source="manual")]
        revision = compare_proposals(old, new)
        with self.assertRaises(WorkflowError):
            approve_destructive_changes(revision, confirmed=False)
        with self.assertRaises(WorkflowError):
            approve_destructive_changes(revision, confirmed=True)
        report = render_revision(revision)
        self.assertIn("changed:", report)
        self.assertIn("confirmation_required: true", report)

    def test_refresh_preserves_duplicate_sentences_and_detects_list_changes(self):
        old = [
            SentenceProposal("SetVolume", ("règle le volume",)),
            SentenceProposal(
                "SetVolume",
                ("règle le volume de {lecteur}",),
                lists=(SentenceList("lecteur", (("salon", "media_player.salon"),)),),
            ),
        ]
        new = [
            SentenceProposal("SetVolume", ("règle le volume",)),
            SentenceProposal(
                "SetVolume",
                ("règle le volume de {lecteur}",),
                lists=(SentenceList("lecteur", (("bureau", "media_player.bureau"),)),),
            ),
        ]
        revision = compare_proposals(old, new)
        self.assertEqual(len(revision.kept), 1)
        self.assertEqual(len(revision.changed), 1)

    def test_incomplete_inventory_has_no_removal(self):
        revision = compare_proposals(
            [SentenceProposal("HassTurnOn", ("allume",))],
            [],
            inventory_complete=False,
        )
        self.assertFalse(revision.removal_candidates)

    def test_removals_require_an_explicitly_complete_inventory(self):
        existing = [SentenceProposal("HassTurnOn", ("allume",))]

        incomplete = compare_proposals(existing, [])
        self.assertFalse(incomplete.inventory_complete)
        self.assertFalse(incomplete.removal_candidates)

        complete = compare_proposals(existing, [], inventory_complete=True)
        self.assertTrue(complete.inventory_complete)
        self.assertEqual(complete.removal_candidates, tuple(existing))

    def test_slot_changes_are_reviewed_and_rendered(self):
        old = [
            SentenceProposal(
                "HassTurnOn",
                ("allume {name}",),
                slots={"domain": "light"},
            )
        ]
        new = [
            SentenceProposal(
                "HassTurnOn",
                ("allume {name}",),
                slots={"domain": "switch"},
            )
        ]

        revision = compare_proposals(old, new)
        self.assertEqual(len(revision.changed), 1)
        report = render_revision(revision)
        self.assertIn("slots={'domain': 'light'}", report)
        self.assertIn("slots={'domain': 'switch'}", report)

    def test_sentence_slots_require_valid_names_and_values(self):
        with self.assertRaises(WorkflowError):
            SentenceProposal(
                "HassTurnOn",
                ("allume {name}",),
                slots={"invalid slot": "light"},
            )
        with self.assertRaises(WorkflowError):
            SentenceProposal(
                "HassTurnOn",
                ("allume {name}",),
                slots={"domain": ""},
            )

    def test_native_export_does_not_overwrite(self):
        proposals = [SentenceProposal("HassTurnOn", ("allume la lumière",))]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            destination = export_sentences(root, "fr", proposals)
            self.assertIn('language: fr', destination.read_text(encoding="utf-8"))
            validate_export(destination, language="fr")
            with self.assertRaises(WorkflowError):
                export_sentences(root, "fr", proposals)

    def test_native_export_preserves_distinct_static_slot_blocks(self):
        proposals = [
            SentenceProposal(
                "HassTurnOn",
                ("allume {name}",),
                slots={"domain": "light"},
            ),
            SentenceProposal(
                "HassTurnOn",
                ("active la scène {name}",),
                slots={"domain": "scene"},
            ),
        ]
        with tempfile.TemporaryDirectory() as directory:
            destination = export_sentences(Path(directory), "fr", proposals)
            content = destination.read_text(encoding="utf-8")
            self.assertEqual(content.count("      - sentences:"), 2)
            self.assertIn('        slots:\n          domain: "light"', content)
            self.assertIn('        slots:\n          domain: "scene"', content)
            validate_export(destination, language="fr")

    def test_yaml_escaping_preserves_quotes_and_newlines(self):
        with tempfile.TemporaryDirectory() as directory:
            destination = export_sentences(
                Path(directory),
                "fr",
                [SentenceProposal("HassTurnOn", ('dit "bonjour"\nmaintenant',))],
            )
            content = destination.read_text(encoding="utf-8")
            self.assertIn(r'\"bonjour\"\n', content)
            validate_export(destination, language="fr")

    def test_export_validation_and_correspondence_storage(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            destination = export_sentences(
                root,
                "fr",
                [SentenceProposal("HassTurnOn", ('dit "bonjour"',))],
            )
            validate_export(destination, language="fr")
            correspondence = root / "private" / "correspondence.json"
            save_correspondence(correspondence, {"light.kitchen": "<entity_1>"})
            self.assertIn("light.kitchen", correspondence.read_text(encoding="utf-8"))
            with self.assertRaises(WorkflowError):
                validate_export(destination, language="en")

    def test_export_validation_rejects_tabs_and_incomplete_lists(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            invalid = root / "invalid.yaml"
            invalid.write_text("language: fr\nintents:\n\tbad\n", encoding="utf-8")
            with self.assertRaises(WorkflowError):
                validate_export(invalid, language="fr")
            invalid.write_text(
                'language: fr\nintents:\n  HassTurnOn:\n    data:\n      - sentences:\n          - "allume"\nlists:\n  name:\n    values:\n      - in: "salon"\n',
                encoding="utf-8",
            )
            with self.assertRaises(WorkflowError):
                validate_export(invalid, language="fr")

    def test_export_supports_reviewed_slot_lists(self):
        with tempfile.TemporaryDirectory() as directory:
            destination = export_sentences(
                Path(directory),
                "fr",
                [
                    SentenceProposal(
                        "SetVolume",
                        ("règle le volume de {lecteur} à {volume}",),
                        lists=(
                            SentenceList(
                                "lecteur",
                                (("salon", "media_player.salon"),),
                            ),
                        ),
                    )
                ],
            )
            content = destination.read_text(encoding="utf-8")
            self.assertIn("lists:", content)
            self.assertIn('in: "salon"', content)

    def test_sentence_lists_reject_ambiguous_values(self):
        with self.assertRaises(WorkflowError):
            SentenceList("lecteur", ())
        with self.assertRaises(WorkflowError):
            SentenceList("lecteur", (("salon", "media_player.salon"), ("salon", "media_player.autre")))

    def test_generation_request_requires_approved_review(self):
        gate = PrivacyGate("approved provider")
        reviewed_payload = {
            "language": "fr",
            "variant": "fr-BE",
            "inventory": ({"entity_id": "light.kitchen"},),
            "existing": [],
            "native_intents": ("HassTurnOn",),
            "sensitive_actions_allowed": False,
        }
        gate.inspect(reviewed_payload)
        with self.assertRaises(WorkflowError):
            build_generation_request(
                gate=gate,
                language="fr",
                variant="fr-BE",
                inventory=[{"entity_id": "light.kitchen"}],
            )
        gate.approve(reviewed=True, anonymized=True)
        request = build_generation_request(
            gate=gate,
            language="fr",
            variant="fr-BE",
            inventory=[{"entity_id": "light.kitchen"}],
            native_intents=["HassTurnOn"],
        )
        self.assertEqual(request.native_intents, ("HassTurnOn",))
        with self.assertRaises(TypeError):
            request.inventory[0]["entity_id"] = "light.other"

    def test_generation_request_rejects_changed_payload_after_review(self):
        gate = PrivacyGate("approved provider")
        reviewed_payload = {
            "language": "fr",
            "variant": "fr-BE",
            "inventory": ({"entity_id": "light.kitchen"},),
            "existing": [],
            "native_intents": (),
            "sensitive_actions_allowed": False,
        }
        gate.inspect(reviewed_payload)
        gate.approve(reviewed=True, anonymized=True)
        with self.assertRaises(WorkflowError):
            build_generation_request(
                gate=gate,
                language="fr",
                variant="fr-BE",
                inventory=[{"entity_id": "light.bedroom"}],
            )

    def test_generation_review_digest_covers_existing_sentence_slots(self):
        existing = SentenceProposal(
            "HassTurnOn",
            ("allume {name}",),
            slots={"domain": "light"},
        )
        reviewed_payload = {
            "language": "fr",
            "variant": "fr-BE",
            "inventory": ({"entity_id": "light.kitchen"},),
            "existing": [
                {
                    "intent": "HassTurnOn",
                    "sentences": ("allume {name}",),
                    "source": "generated",
                    "sensitive": False,
                    "slots": {"domain": "light"},
                    "lists": [],
                }
            ],
            "native_intents": (),
            "sensitive_actions_allowed": False,
        }
        gate = PrivacyGate("approved provider")
        gate.inspect(reviewed_payload)
        gate.approve(reviewed=True)

        with self.assertRaises(WorkflowError):
            build_generation_request(
                gate=gate,
                language="fr",
                variant="fr-BE",
                inventory=[{"entity_id": "light.kitchen"}],
                existing=[
                    SentenceProposal(
                        "HassTurnOn",
                        existing.sentences,
                        slots={"domain": "switch"},
                    )
                ],
            )

    def test_host_generator_is_bounded_by_request_and_output_guards(self):
        gate = PrivacyGate("approved provider")
        reviewed_payload = {
            "language": "fr",
            "variant": "fr-BE",
            "inventory": ({"entity_id": "light.kitchen"},),
            "existing": [],
            "native_intents": (),
            "sensitive_actions_allowed": False,
        }
        gate.inspect(reviewed_payload)
        gate.approve(reviewed=True, anonymized=True)
        request = build_generation_request(
            gate=gate,
            language="fr",
            variant="fr-BE",
            inventory=[{"entity_id": "light.kitchen"}],
        )
        generated = generate_proposals(
            request,
            lambda received: [SentenceProposal("HassTurnOn", ("allume la lumière",))],
        )
        self.assertEqual(generated[0].intent, "HassTurnOn")
        with self.assertRaises(WorkflowError):
            generate_proposals(
                request,
                lambda received: [SentenceProposal("LockDoor", ("verrouille",), sensitive=True)],
            )

    def test_export_rejects_invalid_intent_name(self):
        with self.assertRaises(WorkflowError):
            export_sentences(
                Path(tempfile.mkdtemp()),
                "fr",
                [SentenceProposal("Hass Turn On", ("allume",))],
            )

    def test_export_rejects_unverified_language(self):
        with self.assertRaises(WorkflowError):
            export_sentences(
                Path(tempfile.mkdtemp()),
                "en",
                [SentenceProposal("HassTurnOn", ("turn on",))],
            )
        destination = export_sentences(
            Path(tempfile.mkdtemp()),
            "en",
            [SentenceProposal("HassTurnOn", ("turn on",))],
            supported_languages=("fr", "en"),
        )
        self.assertTrue(destination.is_file())

    def test_sensitive_actions_and_unverified_intent_targets_are_blocked(self):
        with self.assertRaises(WorkflowError):
            export_sentences(
                Path(tempfile.mkdtemp()),
                "fr",
                [SentenceProposal("LockDoor", ("verrouille",), sensitive=True)],
            )
        with self.assertRaises(WorkflowError):
            validate_intent_script([{"entity_id": "lock.front", "authorized": False}])

    def test_diagnostics_distinguish_transcription_and_recognition(self):
        self.assertTrue(diagnose_recognition(transcript=None, recognized_intent=None).startswith("transcription"))
        self.assertTrue(diagnose_recognition(transcript="allume", recognized_intent=None).startswith("recognition"))

    def test_synthetic_text_recognition_never_executes_actions(self):
        proposals = [
            SentenceProposal("HassTurnOn", ("Allume la lumière",)),
            SentenceProposal("HassTurnOff", ("Éteins la lumière",)),
        ]
        self.assertEqual(recognize_text("  allume   LA LUMIÈRE ", proposals), "HassTurnOn")
        self.assertIsNone(recognize_text("allume", proposals))


if __name__ == "__main__":
    unittest.main()
