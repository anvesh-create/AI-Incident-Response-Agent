import json
import unittest

from backend.main import (
    build_hindsight_query,
    build_memory_context,
    extract_error_signatures,
    extract_python_runtime,
    memory_outcome,
    recommendation_diagnostic_counts,
    redact_secrets,
    serialize_recalled_memory,
    select_memory_candidates,
    validate_cause_evidence,
    validate_recommendations,
)
from hindsight_client_api.models.recall_result import RecallResult


class ProvenanceTests(unittest.TestCase):
    def setUp(self):
        self.confirmed = {
            "id": "memory-confirmed",
            "text": "Resolved ModuleNotFoundError: No module named smoke_test_dependency by adding the module; the smoke test exited 0.",
            "type": "experience",
            "context": "user-confirmed incident resolution",
            "document_id": "incident-1-confirmed-resolution",
            "metadata": {"incident_id": "incident-1", "status": "resolved", "confirmed_by_user": "true"},
        }
        self.failed = {
            "id": "memory-failed",
            "text": "Reinstalling requirements for ModuleNotFoundError smoke_test_dependency did not fix the import error.",
            "type": "observation",
            "context": "failed troubleshooting attempt",
            "document_id": "incident-1-attempt-1",
            "metadata": {"incident_id": "incident-1", "result": "failed"},
        }

    def test_sdk_recall_fields_are_preserved(self):
        sdk_result = RecallResult(**self.confirmed)
        serialized = serialize_recalled_memory(sdk_result)
        self.assertEqual(serialized, self.confirmed)

    def test_empty_sdk_metadata_remains_an_empty_object(self):
        sdk_result = RecallResult(id="memory-empty", text="A note", metadata={})
        self.assertEqual(serialize_recalled_memory(sdk_result)["metadata"], {})

    def test_valid_confirmed_resolution_reference(self):
        recommendations, rejected = validate_recommendations(
            [{"step": "Restore the missing module", "rationale": "Satisfy the import.", "memory_ids": ["memory-confirmed"]}],
            [self.confirmed],
        )
        self.assertFalse(rejected)
        self.assertEqual(recommendations[0]["source"], "prior_experience")
        self.assertEqual(recommendations[0]["memory_references"][0]["outcome"], "confirmed_resolution")
        self.assertEqual(recommendations[0]["memory_references"][0]["id"], "memory-confirmed")

    def test_historical_rationale_is_removed_when_real_confirmed_memory_is_attached(self):
        recommendations, rejected = validate_recommendations(
            [{
                "step": "Add the missing dependency to the deployment requirements.",
                "rationale": "A prior incident confirmed this fix worked.",
                "memory_ids": ["memory-confirmed"],
            }],
            [self.confirmed],
        )
        self.assertTrue(rejected)  # model-authored historical prose was sanitized
        self.assertEqual(len(recommendations), 1)
        recommendation = recommendations[0]
        self.assertEqual(recommendation["rationale"], "")
        self.assertEqual(recommendation["source"], "prior_experience")
        self.assertEqual(recommendation["memory_references"], [{
            **self.confirmed,
            "outcome": "confirmed_resolution",
        }])
        self.assertEqual(recommendation["memory_references"][0]["text"], self.confirmed["text"])

    def test_historical_wording_in_actionable_step_is_rejected(self):
        recommendations, rejected = validate_recommendations(
            [{
                "step": "Apply the previous fix by adding the module.",
                "rationale": "The import needs this dependency.",
                "memory_ids": ["memory-confirmed"],
            }],
            [self.confirmed],
        )
        self.assertTrue(rejected)
        self.assertEqual(recommendations, [])

    def test_historical_rationale_without_memory_id_is_rejected(self):
        recommendations, rejected = validate_recommendations(
            [{
                "step": "Inspect the dependency manifest.",
                "rationale": "A known fix solved this previously.",
                "memory_ids": [],
            }],
            [self.confirmed],
        )
        self.assertTrue(rejected)
        self.assertEqual(recommendations, [])

    def test_fabricated_id_cannot_support_historical_claim(self):
        recommendations, rejected = validate_recommendations(
            [{
                "step": "Inspect the dependency manifest.",
                "rationale": "A prior incident confirmed this change.",
                "memory_ids": ["fabricated-memory-id"],
            }],
            [self.confirmed],
        )
        self.assertTrue(rejected)
        self.assertEqual(recommendations, [])

    def test_failed_memory_remains_a_failed_attempt_with_historical_rationale(self):
        recommendations, rejected = validate_recommendations(
            [{
                "step": "Avoid reinstalling unchanged requirements.",
                "rationale": "A previous attempt failed to resolve the error.",
                "memory_ids": ["memory-failed"],
            }],
            [self.failed],
        )
        self.assertTrue(rejected)
        self.assertEqual(len(recommendations), 1)
        reference = recommendations[0]["memory_references"][0]
        self.assertEqual(recommendations[0]["rationale"], "")
        self.assertEqual(reference["text"], self.failed["text"])
        self.assertEqual(reference["outcome"], "failed_attempt")
        self.assertNotEqual(reference["outcome"], "confirmed_resolution")

    def test_unverified_memory_is_not_an_eligible_reference(self):
        unverified = {
            "id": "memory-unverified",
            "text": "Unverified note.",
            "context": "observation",
            "metadata": {},
        }
        recommendations, rejected = validate_recommendations(
            [{"step": "Inspect the module path.", "rationale": "Check packaging.", "memory_ids": ["memory-unverified"]}],
            [unverified],
        )
        self.assertTrue(rejected)
        self.assertEqual(recommendations[0]["source"], "general_suggestion")
        self.assertEqual(recommendations[0]["memory_references"], [])

    def test_fabricated_memory_id_is_not_prior_experience(self):
        recommendations, rejected = validate_recommendations(
            [{"step": "Check the dependency file", "rationale": "Verify the module is included.", "memory_ids": ["invented-id"]}],
            [self.confirmed],
        )
        self.assertTrue(rejected)
        self.assertEqual(recommendations[0]["source"], "general_suggestion")
        self.assertEqual(recommendations[0]["memory_references"], [])

    def test_unsupported_precedent_is_removed(self):
        recommendations, rejected = validate_recommendations(
            [
                {"step": "Check the dependency file", "rationale": "Verify packaging.", "precedent": "Earlier incidents succeeded with this fix."},
                {"step": "Apply the old fix", "rationale": "The known fix worked last time.", "memory_ids": []},
            ],
            [],
        )
        self.assertTrue(rejected)
        self.assertEqual(len(recommendations), 1)
        self.assertEqual(recommendations[0]["source"], "general_suggestion")
        self.assertNotIn("precedent", recommendations[0])

    def test_valid_log_citation_is_labeled_current_log(self):
        causes, rejected = validate_cause_evidence(
            [{"title": "Missing module", "explanation": "The import failed.", "evidence": [{"line": 1, "excerpt": "import smoke_test_dependency"}]}],
            ["import smoke_test_dependency"],
        )
        self.assertFalse(rejected)
        self.assertEqual(causes[0]["evidence"][0]["source"], "current_log")
        self.assertEqual(causes[0]["evidence"][0]["line"], 1)

    def test_failed_attempt_cannot_be_classified_as_a_fix(self):
        recommendations, _ = validate_recommendations(
            [{"step": "Avoid reinstalling unchanged requirements", "rationale": "Inspect the declared modules.", "memory_ids": ["memory-failed"], "source": "confirmed_resolution"}],
            [self.failed],
        )
        reference = recommendations[0]["memory_references"][0]
        self.assertEqual(recommendations[0]["source"], "prior_experience")
        self.assertEqual(reference["outcome"], "failed_attempt")
        self.assertNotEqual(reference["outcome"], "confirmed_resolution")
        self.assertEqual(memory_outcome(self.failed), "failed_attempt")

    def test_cause_mixing_log_and_memory_evidence_is_rejected(self):
        causes, rejected = validate_cause_evidence(
            [{
                "title": "Missing module",
                "explanation": "The import is unresolved.",
                "evidence": [
                    {"source": "current_log", "line": 1, "excerpt": "import smoke_test_dependency"},
                    {"source": "hindsight_memory", "memory_id": "memory-confirmed", "excerpt": "Added the missing module"},
                ],
            }],
            ["import smoke_test_dependency"],
        )
        self.assertTrue(rejected)
        self.assertEqual(causes, [])

    def test_no_recalled_memories_yields_general_suggestion(self):
        recommendations, rejected = validate_recommendations(
            [{"step": "Inspect the module import path", "rationale": "Confirm the file is available.", "memory_ids": []}],
            [],
        )
        self.assertFalse(rejected)
        self.assertEqual(recommendations[0]["source"], "general_suggestion")
        self.assertEqual(recommendations[0]["memory_references"], [])

    def test_error_signature_extraction_and_contextual_recall_query(self):
        logs = "Runtime: Python 3.13\nModuleNotFoundError: No module named 'smoke_test_dependency'\n"
        signatures = extract_error_signatures(logs)
        self.assertIn({"kind": "missing_module", "value": "smoke_test_dependency"}, signatures)
        self.assertIn({"kind": "exception", "value": "ModuleNotFoundError"}, signatures)
        self.assertEqual(extract_python_runtime(logs), "Python 3.13")
        query = build_hindsight_query(logs, "payments-api", "GitHub Actions", "build-9", signatures, "Python 3.13")
        for term in ("payments-api", "GitHub Actions", "build-9", "smoke_test_dependency", "Python 3.13"):
            self.assertIn(term, query)

    def test_recall_query_only_receives_redacted_log_text(self):
        safe_logs, was_redacted = redact_secrets("GROQ_API_KEY=local-test-secret-123\nModuleNotFoundError: No module named 'sample_mod'")
        self.assertTrue(was_redacted)
        query = build_hindsight_query(
            safe_logs, "test-service", "local", "build-1", extract_error_signatures(safe_logs), ""
        )
        self.assertNotIn("local-test-secret-123", query)
        self.assertIn("[REDACTED]", query)

    def test_candidates_prioritize_matching_confirmed_and_keep_failed_separate(self):
        duplicate = {
            **self.confirmed,
            "id": "memory-confirmed-duplicate",
            "text": "Incident resolved.",
        }
        unverified = {
            "id": "memory-unverified",
            "text": "ModuleNotFoundError smoke_test_dependency was mentioned.",
            "type": "observation",
            "context": None,
            "document_id": None,
            "metadata": None,
        }
        signatures = [
            {"kind": "missing_module", "value": "smoke_test_dependency"},
            {"kind": "exception", "value": "ModuleNotFoundError"},
        ]
        selected, counts = select_memory_candidates(
            [unverified, duplicate, self.failed, self.confirmed], signatures, "payments-api", "Python 3.13"
        )
        self.assertEqual([item["id"] for item in selected], ["memory-confirmed", "memory-failed"])
        self.assertEqual(memory_outcome(selected[0]), "confirmed_resolution")
        self.assertEqual(memory_outcome(selected[1]), "failed_attempt")
        self.assertEqual(counts["confirmed_resolution_result_count"], 2)
        self.assertEqual(counts["failed_attempt_result_count"], 1)
        self.assertEqual(counts["unverified_result_count"], 1)
        self.assertEqual(counts["deduplicated_eligible_result_count"], 1)

    def test_memory_context_labels_outcomes_and_omits_unverified(self):
        unverified = {"id": "memory-unverified", "text": "untrusted note", "metadata": None}
        context = build_memory_context([self.confirmed, self.failed, unverified])
        self.assertIn("CONFIRMED_RESOLUTION", context)
        self.assertIn("FAILED_ATTEMPT_NOT_A_FIX", context)
        self.assertNotIn("untrusted note", context)
        self.assertIn("memory-confirmed", context)
        self.assertIn("memory-failed", context)

    def test_memory_diagnostics_are_counts_only(self):
        raw = [{"step": "Try a safe check", "rationale": "Inspect the module.", "memory_ids": ["fake-id"], "precedent": "unsupported claim"}]
        validated = [{"step": "Try a safe check", "rationale": "Inspect the module.", "source": "general_suggestion", "memory_references": []}]
        counts = recommendation_diagnostic_counts(raw, validated, [self.confirmed])
        self.assertTrue(counts)
        self.assertTrue(all(isinstance(value, int) for value in counts.values()))
        self.assertEqual(counts["rejected_memory_reference_count"], 1)
        self.assertEqual(counts["unsupported_precedent_count"], 1)
        self.assertNotIn("fake-id", json.dumps(counts))
        self.assertNotIn("unsupported claim", json.dumps(counts))

    def test_historical_diagnostics_distinguish_sanitized_absent_and_invalid_ids(self):
        raw = [
            {"step": "Inspect the package.", "rationale": "A prior incident confirms this.", "memory_ids": ["memory-confirmed"]},
            {"step": "Inspect the package.", "rationale": "A prior incident confirms this.", "memory_ids": []},
            {"step": "Inspect the package.", "rationale": "A prior incident confirms this.", "memory_ids": ["fabricated-id"]},
        ]
        validated, _ = validate_recommendations(raw, [self.confirmed])
        counts = recommendation_diagnostic_counts(raw, validated, [self.confirmed])
        self.assertEqual(counts["historical_rationale_sanitized_count"], 1)
        self.assertEqual(counts["historical_without_memory_ids_rejected_count"], 1)
        self.assertEqual(counts["historical_with_invalid_memory_ids_rejected_count"], 1)
        self.assertEqual(counts["historical_recommendation_dropped_count"], 2)
        self.assertTrue(all(isinstance(value, int) for value in counts.values()))
        self.assertNotIn("fabricated-id", json.dumps(counts))


if __name__ == "__main__":
    unittest.main()
