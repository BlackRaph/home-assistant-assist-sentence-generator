import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from assist_sentence_generator import (
    PrivacyGate,
    RecognitionCase,
    SentenceList,
    SentenceProposal,
    WorkflowError,
    anonymize,
    audit_french_grammar,
    candidate_test_cases,
    approve_destructive_changes,
    build_generation_request,
    compare_proposals,
    diagnose_recognition,
    export_sentences,
    generate_french_candidates,
    generate_proposals,
    recognize_text,
    render_revision,
    render_recognition_report,
    run_offline_recognition_tests,
    restore,
    save_correspondence,
    select_inventory,
    validate_export,
    validate_intent_script,
)


class WorkflowTests(unittest.TestCase):
    def test_cli_audit_and_offline_report(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = export_sentences(
                root, "fr",
                [SentenceProposal(
                    "HassTurnOn", ("commande test unique",),
                    slots={"name": "lampe test", "domain": "light"},
                )],
            )
            cases = root / "cases.json"
            cases.write_text(json.dumps({
                "cases": [{
                    "sentence": "commande test unique",
                    "expected_intent": "HassTurnOn",
                    "expected_slots": {"domain": "light"},
                }],
            }), encoding="utf-8")
            env = {**os.environ, "PYTHONIOENCODING": "utf-8"}
            command = [sys.executable, "-m", "assist_sentence_generator"]
            audit = subprocess.run(
                command + ["audit", str(path)], capture_output=True,
                text=True, encoding="utf-8", env=env, check=False,
            )
            self.assertEqual(audit.returncode, 3, audit.stderr)
            self.assertIn("runtime_unverified", audit.stdout)
            report = subprocess.run(
                command + ["test", str(cases), "--export", str(path)],
                capture_output=True, text=True, encoding="utf-8", env=env, check=False,
            )
            self.assertEqual(report.returncode, 0, report.stderr)
            self.assertIn("matched_offline", report.stdout)
            cases.write_text('{"cases": []}', encoding="utf-8")
            invalid = subprocess.run(
                command + ["test", str(cases)], capture_output=True,
                text=True, encoding="utf-8", env=env, check=False,
            )
            self.assertEqual(invalid.returncode, 2)
            self.assertIn("At least one", invalid.stderr)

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

    def test_switches_are_always_unsafe_for_candidates_and_exports(self):
        inventory = [{
            "entity_id": "switch.a", "domain": "switch", "assist_names": ["prise test"],
            "assist_names_verified": True, "exposed": True, "sensitive": False,
        }]
        batch = generate_french_candidates(
            inventory, inventory_complete=True,
            verified_intents={"HassTurnOn", "HassTurnOff"},
            area_names=(), floor_names=(),
        )
        self.assertFalse(batch.candidates)
        self.assertEqual(
            batch.excluded,
            (("switch.a", "Switch domain is always treated as unsafe"),),
        )
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(WorkflowError, "unsafe"):
                export_sentences(
                    Path(directory), "fr",
                    [SentenceProposal(
                        "HassTurnOn", ("allume {name}",), slots={"domain": "switch"},
                    )],
                )

    def test_export_requires_fixed_safe_domains_for_action_intents(self):
        unsafe_proposals = (
            SentenceProposal("HassTurnOn", ("active {name}",)),
            SentenceProposal(
                "HassTurnOff", ("éteins {name}",), slots={"domain": "switch"},
            ),
            SentenceProposal(
                "HassTurnOn", ("active {name}",), slots={"domain": "scene"},
            ),
            SentenceProposal(
                "HassLightSet", ("règle {name}",), slots={"domain": "fan"},
            ),
            SentenceProposal(
                "HassFanSetSpeed", ("règle {name}",), slots={"domain": "light"},
            ),
        )
        with tempfile.TemporaryDirectory() as directory:
            for proposal in unsafe_proposals:
                with self.subTest(intent=proposal.intent, slots=dict(proposal.slots)):
                    with self.assertRaises(WorkflowError):
                        export_sentences(Path(directory), "fr", [proposal])

    def test_candidate_generation_is_exposure_and_switch_bounded(self):
        inventory = [
            {"entity_id": "light.a", "domain": "light", "assist_names": ["lampe bureau"],
             "assist_names_verified": True, "exposed": True, "sensitive": False},
            {"entity_id": "switch.a", "domain": "switch", "assist_names": ["prise aquarium"],
             "assist_names_verified": True, "exposed": True, "sensitive": False},
            {"entity_id": "sensor.a", "domain": "sensor", "assist_names": ["température"],
             "assist_names_verified": True, "sensitive": False},
            {"entity_id": "climate.a", "domain": "climate", "assist_names": ["chauffage"],
             "assist_names_verified": True, "exposed": True, "sensitive": False,
             "capabilities_verified": True, "capabilities": ["target_temperature"]},
        ]
        intents = {"HassTurnOn", "HassTurnOff", "HassClimateSetTemperature"}
        batch = generate_french_candidates(
            inventory, inventory_complete=True, verified_intents=intents,
            area_names=(), floor_names=(),
        )
        self.assertEqual({candidate.entity_id for candidate in batch.candidates},
                         {"light.a", "climate.a"})
        self.assertTrue(any(
            entity_id == "switch.a" and "unsafe" in reason
            for entity_id, reason in batch.excluded
        ))
        self.assertTrue(any(entity_id == "sensor.a" for entity_id, _ in batch.excluded))
        with self.assertRaises(WorkflowError):
            generate_french_candidates(inventory, inventory_complete=False, verified_intents=intents,
                                       area_names=(), floor_names=())
        with self.assertRaises(WorkflowError):
            generate_french_candidates(inventory, inventory_complete=True, verified_intents=intents)

    def test_candidates_block_name_collisions_and_unknown_capabilities(self):
        inventory = [
            {"entity_id": "light.a", "domain": "light", "assist_names": ["salon"],
             "assist_names_verified": True, "exposed": True, "sensitive": False},
            {"entity_id": "switch.a", "domain": "switch", "assist_names": ["Salon"],
             "assist_names_verified": True, "exposed": False, "sensitive": False},
            {"entity_id": "media_player.a", "domain": "media_player",
             "assist_names": ["télé"], "assist_names_verified": True,
             "exposed": True, "sensitive": False},
        ]
        batch = generate_french_candidates(
            inventory, inventory_complete=True,
            verified_intents={"HassTurnOn", "HassTurnOff"}, area_names=(), floor_names=(),
        )
        self.assertFalse(batch.candidates)
        self.assertTrue(any(entity_id == "light.a" and "Ambiguous" in reason
                            for entity_id, reason in batch.excluded))
        self.assertTrue(any(entity_id == "media_player.a" and "Capabilities" in reason
                            for entity_id, reason in batch.excluded))

    def test_candidate_generation_covers_verified_safe_domains(self):
        inventory = [
            {"entity_id": "sensor.a", "domain": "sensor",
             "assist_names": ["capteur test"], "assist_names_verified": True,
             "exposed": True, "sensitive": False},
            {"entity_id": "binary_sensor.a", "domain": "binary_sensor",
             "assist_names": ["détecteur test"], "assist_names_verified": True,
             "exposed": True, "sensitive": False},
            {"entity_id": "light.a", "domain": "light",
             "assist_names": ["lampe test"], "assist_names_verified": True,
             "exposed": True, "sensitive": False, "capabilities_verified": True,
             "capabilities": ["brightness", "color"]},
            {"entity_id": "climate.a", "domain": "climate",
             "assist_names": ["thermostat test"], "assist_names_verified": True,
             "exposed": True, "sensitive": False, "capabilities_verified": True,
             "capabilities": ["target_temperature"]},
            {"entity_id": "fan.a", "domain": "fan",
             "assist_names": ["ventilateur test"], "assist_names_verified": True,
             "exposed": True, "sensitive": False, "capabilities_verified": True,
             "capabilities": ["percentage"]},
            {"entity_id": "media_player.a", "domain": "media_player",
             "assist_names": ["lecteur test"], "assist_names_verified": True,
             "exposed": True, "sensitive": False, "capabilities_verified": True,
             "capabilities": [
                 "pause", "unpause", "volume_mute", "volume_step",
                 "next", "previous", "volume_level",
             ]},
            {"entity_id": "vacuum.a", "domain": "vacuum",
             "assist_names": ["aspirateur test"], "assist_names_verified": True,
             "exposed": True, "sensitive": False, "capabilities_verified": True,
             "capabilities": ["start", "return_to_base"]},
            {"entity_id": "scene.a", "domain": "scene",
             "assist_names": ["scène test"], "assist_names_verified": True,
             "exposed": True, "sensitive": False},
            {"entity_id": "todo.a", "domain": "todo",
             "assist_names": ["liste test"], "assist_names_verified": True,
             "exposed": True, "sensitive": False},
        ]
        intents = {
            "HassGetState", "HassTurnOn", "HassTurnOff", "HassLightSet",
            "HassClimateSetTemperature", "HassFanSetSpeed", "HassMediaPause",
            "HassMediaUnpause", "HassMediaPlayerMute", "HassMediaPlayerUnmute",
            "HassSetVolumeRelative", "HassMediaNext", "HassMediaPrevious",
            "HassSetVolume", "HassVacuumStart", "HassVacuumReturnToBase",
        }
        batch = generate_french_candidates(
            inventory, inventory_complete=True, verified_intents=intents,
            area_names=(), floor_names=(),
        )
        candidate_domains = {
            candidate.entity_id.partition(".")[0] for candidate in batch.candidates
        }
        self.assertEqual(
            candidate_domains,
            {"sensor", "binary_sensor", "light", "climate", "fan", "media_player", "vacuum"},
        )
        self.assertTrue(any(entity_id == "scene.a" for entity_id, _ in batch.excluded))
        self.assertTrue(any(entity_id == "todo.a" for entity_id, _ in batch.excluded))
        results = run_offline_recognition_tests(
            candidate_test_cases(batch.candidates), candidates=batch.candidates,
        )
        self.assertTrue(results)
        self.assertTrue(
            all(result.result == "matched_offline" for result in results),
            "\n".join(
                f"{result.result}: {result.sentence} -> {result.obtained}"
                for result in results if result.result != "matched_offline"
            ),
        )

    def test_candidate_name_collisions_follow_hassil_punctuation_normalization(self):
        inventory = [
            {"entity_id": "light.a", "domain": "light",
             "assist_names": ["lampe bureau"], "assist_names_verified": True,
             "exposed": True, "sensitive": False},
            {"entity_id": "switch.a", "domain": "switch",
             "assist_names": ["lampe, bureau"], "assist_names_verified": True,
             "exposed": False, "sensitive": False},
        ]
        batch = generate_french_candidates(
            inventory, inventory_complete=True, verified_intents={"HassTurnOn"},
            area_names=(), floor_names=(),
        )
        self.assertFalse(batch.candidates)
        self.assertTrue(any(entity_id == "light.a" and "Ambiguous" in reason
                            for entity_id, reason in batch.excluded))

    def test_candidate_tests_run_in_memory_without_exporting(self):
        inventory = [{
            "entity_id": "climate.a", "domain": "climate",
            "assist_names": ["thermostat test"], "assist_names_verified": True,
            "exposed": True, "sensitive": False,
            "capabilities_verified": True, "capabilities": ["target_temperature"],
        }]
        batch = generate_french_candidates(
            inventory, inventory_complete=True,
            verified_intents={"HassClimateSetTemperature"}, area_names=(), floor_names=(),
        )
        cases = candidate_test_cases(batch.candidates)
        self.assertEqual(len(cases), 1)
        self.assertIn("20 degrés", cases[0].sentence)
        results = run_offline_recognition_tests(cases, candidates=batch.candidates)
        self.assertEqual(results[0].result, "matched_offline")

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
        old = SentenceProposal("HassTurnOn", ("allume",))
        revision = compare_proposals(
            [old],
            [],
            inventory_complete=False,
        )
        self.assertFalse(revision.removal_candidates)
        self.assertEqual(revision.kept, (old,))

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
        proposals = [SentenceProposal(
            "HassTurnOn", ("allume la lumière",), slots={"domain": "light"},
        )]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            destination = export_sentences(root, "fr", proposals)
            self.assertIn('language: fr', destination.read_text(encoding="utf-8"))
            validate_export(destination, language="fr")
            with self.assertRaises(WorkflowError):
                export_sentences(root, "fr", proposals)

    def test_overwrite_creates_backup_and_refuses_to_replace_it(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            original = [SentenceProposal(
                "HassTurnOn", ("allume",), slots={"domain": "light"},
            )]
            new = [SentenceProposal(
                "HassTurnOff", ("éteins",), slots={"domain": "light"},
            )]
            destination = export_sentences(root, "fr", original)
            previous = destination.read_bytes()
            export_sentences(root, "fr", new, overwrite=True)
            backup = destination.with_name(destination.name + ".bak")
            self.assertEqual(backup.read_bytes(), previous)
            current = destination.read_bytes()
            with self.assertRaises(FileExistsError):
                export_sentences(root, "fr", original, overwrite=True)
            self.assertEqual(destination.read_bytes(), current)

    def test_invalid_export_neither_overwrites_nor_creates_backup(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = export_sentences(
                root, "fr", [SentenceProposal(
                    "HassTurnOn", ("allume",), slots={"domain": "light"},
                )]
            )
            previous = path.read_bytes()
            with self.assertRaises(WorkflowError):
                export_sentences(
                    root, "fr", [SentenceProposal(
                        "HassTurnOn", (" ",), slots={"domain": "light"},
                    )],
                    overwrite=True,
                )
            self.assertEqual(path.read_bytes(), previous)
            self.assertFalse(path.with_name(path.name + ".bak").exists())
            with self.assertRaises(WorkflowError):
                export_sentences(root, "fr", [], filename="empty.yaml")
            self.assertFalse(path.with_name("empty.yaml").exists())

    def test_native_export_preserves_distinct_static_slot_blocks(self):
        proposals = [
            SentenceProposal(
                "HassTurnOn",
                ("allume {name}",),
                slots={"domain": "light"},
            ),
            SentenceProposal(
                "HassTurnOn",
                ("fais tourner {name}",),
                slots={"domain": "fan"},
            ),
        ]
        with tempfile.TemporaryDirectory() as directory:
            destination = export_sentences(Path(directory), "fr", proposals)
            content = destination.read_text(encoding="utf-8")
            self.assertEqual(content.count("      - sentences:"), 2)
            self.assertIn('        slots:\n          domain: "light"', content)
            self.assertIn('        slots:\n          domain: "fan"', content)
            validate_export(destination, language="fr")

    def test_yaml_escaping_preserves_quotes_and_newlines(self):
        with tempfile.TemporaryDirectory() as directory:
            destination = export_sentences(
                Path(directory),
                "fr",
                [SentenceProposal(
                    "HassTurnOn", ('dit "bonjour"\nmaintenant',),
                    slots={"domain": "light"},
                )],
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
                [SentenceProposal(
                    "HassTurnOn", ('dit "bonjour"',), slots={"domain": "light"},
                )],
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
                'language: fr\nintents:\n  HassTurnOn:\n    data:\n      - sentences:\n          - "allume"\nlists:\n  name:\n    values:\n      - out: "salon"\n',
                encoding="utf-8",
            )
            with self.assertRaises(WorkflowError):
                validate_export(invalid, language="fr")

    def test_export_validation_accepts_list_entry_with_only_input(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "lists.yaml"
            path.write_text(
                'language: fr\nintents:\n  HassTurnOn:\n    data:\n'
                '      - sentences:\n          - "allume {name}"\n'
                'lists:\n  name:\n    values:\n      - in: "salon"\n',
                encoding="utf-8",
            )
            validate_export(path, language="fr")

    def test_export_validation_rejects_duplicate_and_invalid_yaml(self):
        with tempfile.TemporaryDirectory() as directory:
            invalid = Path(directory) / "invalid.yaml"
            invalid.write_text("language: fr\nintents: {}\nintents: {}\n", encoding="utf-8")
            with self.assertRaises(WorkflowError):
                validate_export(invalid, language="fr")
            invalid.write_text("language: fr\nintents: [\n", encoding="utf-8")
            with self.assertRaises(WorkflowError):
                validate_export(invalid, language="fr")

    def test_french_grammar_audit_reports_invalid_templates_and_missing_slots(self):
        with tempfile.TemporaryDirectory() as directory:
            path = export_sentences(
                Path(directory), "fr",
                [
                    SentenceProposal("HassClimateSetTemperature", (
                        "mets {name} à température",
                        "mets {name} à {missing:temperature}",
                        "mets (la température",
                    )),
                    SentenceProposal(
                        "HassTurnOn", ("allume {name}",), slots={"domain": "light"},
                    ),
                    SentenceProposal(
                        "HassTurnOff", ("allume {name}",), slots={"domain": "light"},
                    ),
                ],
            )
            findings = audit_french_grammar(path)
            codes = {finding.code for finding in findings}
            self.assertTrue({"missing_slot", "unknown_list", "syntax", "duplicate"} <= codes)

    def test_french_grammar_audit_checks_fixed_slot_types_and_domains(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "actions.yaml"
            path.write_text(
                'language: fr\nintents:\n'
                '  HassFanSetSpeed:\n    data:\n'
                '      - sentences: ["règle {name}"]\n'
                '        slots:\n          domain: light\n          percentage: "200"\n'
                '  HassClimateSetTemperature:\n    data:\n'
                '      - sentences: ["mets {name}"]\n'
                '        slots:\n          temperature: froid\n          unexpected: x\n',
                encoding="utf-8",
            )
            findings = audit_french_grammar(path)
            invalid = [finding for finding in findings if finding.code == "invalid_fixed_slot"]
            self.assertEqual(len(invalid), 3)
            self.assertTrue(any(finding.code == "unrecognized_slot" for finding in findings))

    def test_action_audit_flags_unrestricted_mixed_and_global_domains(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "actions.yaml"
            path.write_text(
                'language: fr\nintents:\n  HassTurnOn:\n    data:\n'
                '      - sentences: ["allume {name}"]\n'
                '      - sentences: ["active {name}"]\n'
                '        slots:\n          domain: [light, switch]\n'
                '      - sentences: ["active la scène {name}"]\n'
                '        slots:\n          domain: scene\n'
                '      - sentences: ["allume toutes les lumières"]\n'
                '        slots:\n          name: all\n          domain: light\n',
                encoding="utf-8",
            )
            findings = audit_french_grammar(path)
            self.assertTrue({
                "action_domain_unverified", "unsafe_switch_action",
                "unsafe_scene_action", "global_scope_unverified",
            } <= {finding.code for finding in findings})

    def test_action_audit_requires_domain_for_light_and_fan_controls(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "actions.yaml"
            path.write_text(
                'language: fr\nintents:\n  HassLightSet:\n    data:\n'
                '      - sentences: ["attribue {color} à {name}"]\n'
                '  HassFanSetSpeed:\n    data:\n'
                '      - sentences: ["fixe {name} à {fan_speed:percentage} pour cent"]\n'
                '        slots:\n          domain: light\n',
                encoding="utf-8",
            )
            findings = audit_french_grammar(path)
            unverified = [
                finding for finding in findings
                if finding.code == "action_domain_unverified"
            ]
            self.assertEqual({finding.intent for finding in unverified},
                             {"HassLightSet", "HassFanSetSpeed"})

    def test_cli_audit_fails_on_exact_native_duplicate(self):
        with tempfile.TemporaryDirectory() as directory:
            path = export_sentences(
                Path(directory), "fr",
                [SentenceProposal(
                    "HassMediaPause", ("pause",), slots={"name": "lecteur test"},
                )],
            )
            env = {**os.environ, "PYTHONIOENCODING": "utf-8"}
            result = subprocess.run(
                [sys.executable, "-m", "assist_sentence_generator", "audit", str(path)],
                capture_output=True, text=True, encoding="utf-8", env=env, check=False,
            )
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertIn("native_duplicate", result.stdout)

    def test_french_grammar_audit_detects_missing_and_cyclic_rules(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "rules.yaml"
            path.write_text(
                'language: fr\nintents:\n  HassTurnOn:\n    data:\n'
                '      - sentences:\n          - "<missing> {name}"\n'
                '          - "<cycle_a> {name}"\n'
                'expansion_rules:\n  cycle_a: "<cycle_b>"\n'
                '  cycle_b: "<cycle_a>"\n',
                encoding="utf-8",
            )
            findings = audit_french_grammar(path)
            self.assertTrue({"unknown_rule", "cyclic_rule"} <= {item.code for item in findings})

    def test_expansion_rule_validation_and_analysis_limits(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "rules.yaml"
            prefix = (
                'language: fr\nintents:\n  HassTurnOn:\n    data:\n'
                '      - sentences:\n          - "<r0> {name}"\n'
            )
            path.write_text(prefix + "expansion_rules:\n  r0: 5\n", encoding="utf-8")
            with self.assertRaises(WorkflowError):
                validate_export(path, language="fr")
            rules = "".join(f'  r{i}: "<r{i + 1}> <r{i + 1}>"\n' for i in range(16))
            path.write_text(prefix + "expansion_rules:\n" + rules + '  r16: "x"\n',
                            encoding="utf-8")
            findings = audit_french_grammar(path)
            self.assertTrue(any(finding.code == "incomplete_audit" for finding in findings))

    def test_offline_recognition_reports_ambiguity_without_executing_actions(self):
        results = run_offline_recognition_tests(
            [
                RecognitionCase("allume salon", "HassTurnOn"),
                RecognitionCase("phrase inventée introuvable", "HassTurnOn"),
            ],
            names=["salon"], areas=["salon"], floors=["salon"],
        )
        self.assertEqual(results[0].result, "ambiguous")
        self.assertIn('"area": "salon"', " ".join(results[0].obtained))
        self.assertIn('"floor": "salon"', " ".join(results[0].obtained))
        self.assertEqual(results[1].result, "unmatched")
        self.assertIn("ambiguous", render_recognition_report(results))

    def test_offline_recognition_checks_expected_fixed_slots(self):
        with tempfile.TemporaryDirectory() as directory:
            path = export_sentences(
                Path(directory), "fr",
                [SentenceProposal(
                    "HassTurnOn", ("phrase test unique ici",),
                    slots={"name": "lampe test", "domain": "light"},
                )],
            )
            cases = [
                RecognitionCase("phrase test unique ici", "HassTurnOn", {"domain": "light"}),
                RecognitionCase("phrase test unique ici", "HassTurnOn", {"domain": "switch"}),
                RecognitionCase("phrase test unique ici", "HassTurnOff"),
            ]
            results = run_offline_recognition_tests(cases, export_path=path)
            self.assertEqual(
                [result.result for result in results],
                ["matched_offline", "wrong_slots", "wrong_intent"],
            )

    def test_offline_recognition_provides_native_entity_domain_context(self):
        case = RecognitionCase("allume lampe test", "HassTurnOn", {"name": "lampe test"})
        result = run_offline_recognition_tests(
            [case], name_contexts=[("lampe test", "light")]
        )[0]
        self.assertEqual(result.result, "matched_offline")

    def test_offline_recognition_reports_native_duplicate_without_slot_difference(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "legacy.yaml"
            path.write_text(
                'language: fr\nintents:\n  HassTurnOn:\n    data:\n'
                '      - sentences: ["allume lampe test"]\n'
                '        slots:\n          name: "lampe test"\n',
                encoding="utf-8",
            )
            result = run_offline_recognition_tests(
                [RecognitionCase("allume lampe test", "HassTurnOn")],
                export_path=path, name_contexts=[("lampe test", "light")],
            )[0]
            self.assertEqual(result.result, "duplicate_native")
            self.assertIn("custom", result.obtained[0])
            self.assertIn("native", result.obtained[0])

    def test_offline_global_light_command_reports_the_fixed_scope(self):
        with tempfile.TemporaryDirectory() as directory:
            path = export_sentences(
                Path(directory), "fr",
                [SentenceProposal(
                    "HassTurnOn", ("allume toutes les lumières",),
                    slots={"name": "all", "domain": "light"},
                )],
            )
            result = run_offline_recognition_tests(
                [RecognitionCase("allume toutes les lumières", "HassTurnOn",
                                 {"name": "all", "domain": "light"})],
                export_path=path,
            )[0]
            self.assertEqual(result.result, "matched_offline")
            self.assertIn('"name": "all"', result.obtained[0])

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
            [SentenceProposal(
                "HassTurnOn", ("turn on",), slots={"domain": "light"},
            )],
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

    def test_diagnostics_distinguish_bad_transcript_target_and_execution(self):
        self.assertTrue(diagnose_recognition(
            spoken_text="Éteins le sapin", transcript="Est un sapin",
            recognized_intent=None,
        ).startswith("transcription_failure"))
        self.assertTrue(diagnose_recognition(
            spoken_text="Éteins le sapin", transcript="Éteins le sapin",
            recognized_intent=None,
        ).startswith("recognition_failure"))
        self.assertTrue(diagnose_recognition(
            transcript="éteins la lumière", recognized_intent="HassTurnOff",
            target_matches=False,
        ).startswith("targeting_failure"))
        self.assertTrue(diagnose_recognition(
            transcript="éteins la lumière", recognized_intent="HassTurnOff",
            target_matches=True, action_succeeded=False,
        ).startswith("execution_failure"))

    def test_synthetic_text_recognition_never_executes_actions(self):
        proposals = [
            SentenceProposal("HassTurnOn", ("Allume la lumière",)),
            SentenceProposal("HassTurnOff", ("Éteins la lumière",)),
        ]
        self.assertEqual(recognize_text("  allume   LA LUMIÈRE ", proposals), "HassTurnOn")
        self.assertIsNone(recognize_text("allume", proposals))


if __name__ == "__main__":
    unittest.main()
