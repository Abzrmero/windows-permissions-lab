import copy
import unittest

from audit import audit, aggregate, RIGHTS, SYNC
from report import render_html, safe_cell

USERS = "S-1-5-32-545"
EVERYONE = "S-1-1-0"
RX = RIGHTS["ReadAndExecute"]


def entry(mask, sid=USERS, access="Allow", inherited=False, inherit_only=False):
    return {"sid": sid, "mask": mask, "type": access,
            "inherited": inherited, "inherit_only": inherit_only}


def snapshot(*entries, name="Shared", status="ok"):
    return {"schema": 1, "folders": [{"name": name, "status": status,
                                      "entries": list(entries)}]}


def policy():
    return {"schema": 1, "folders": [{"name": "Shared", "rules": [
        {"sid": USERS, "label": "Users", "minimum": "ReadAndExecute",
         "maximum": "ReadAndExecute"},
        {"sid": EVERYONE, "label": "Everyone", "minimum": "None", "maximum": "None"}
    ]}]}


def codes(result):
    return [finding["code"] for finding in result[0]["findings"]]


class AuditTests(unittest.TestCase):
    def test_matching_acl(self):
        result = audit(snapshot(entry(RX | SYNC)), policy())
        self.assertEqual(result[0]["status"], "PASS")
        self.assertFalse(codes(result))

    def test_missing_group(self):
        result = audit(snapshot(), policy())
        self.assertEqual(codes(result), ["MISSING_ALLOW"])

    def test_modify_exceeds_read_policy(self):
        result = audit(snapshot(entry(RIGHTS["Modify"] | SYNC)), policy())
        self.assertEqual(codes(result), ["EXCESS_ALLOW"])

    def test_everyone_full_control(self):
        result = audit(snapshot(entry(RX), entry(RIGHTS["FullControl"], EVERYONE)), policy())
        self.assertEqual(codes(result), ["EXCESS_ALLOW"])
        self.assertEqual(result[0]["findings"][0]["identity"], "Everyone")

    def test_deny_overlaps_minimum(self):
        result = audit(snapshot(entry(RX), entry(1, access="Deny")), policy())
        self.assertEqual(codes(result), ["DENY_OVERLAP"])

    def test_inherited_allow_counts(self):
        result = audit(snapshot(entry(RX, inherited=True)), policy())
        self.assertEqual(result[0]["status"], "PASS")

    def test_inherit_only_is_not_folder_access(self):
        result = audit(snapshot(entry(RX, inherit_only=True)), policy())
        self.assertEqual(codes(result), ["MISSING_ALLOW"])

    def test_combines_access_bits(self):
        allow, deny = aggregate([entry(RX & ~1), entry(1)], USERS)
        self.assertEqual(allow, RX)
        self.assertEqual(deny, 0)

    def test_unlisted_trustee_requires_review(self):
        result = audit(snapshot(entry(RX), entry(RX, "S-1-5-11")), policy())
        self.assertEqual(codes(result), ["UNLISTED_TRUSTEES"])

    def test_collection_failure_is_error(self):
        result = audit(snapshot(status="error"), policy())
        self.assertEqual(result[0]["status"], "ERROR")
        self.assertEqual(codes(result), ["UNREADABLE"])

    def test_missing_and_unexpected_folder(self):
        result = audit(snapshot(entry(RX), name="Other"), policy())
        self.assertEqual(codes(result), ["MISSING_FOLDER"])
        self.assertEqual(result[1]["findings"][0]["code"], "UNEXPECTED_FOLDER")

    def test_bad_snapshot_mask_rejected(self):
        for invalid in [True, -1, "131241", 2**32]:
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                audit(snapshot(entry(invalid)), policy())

    def test_invalid_schema_rejected(self):
        with self.assertRaises(ValueError):
            audit({"schema": True, "folders": []}, policy())

    def test_duplicate_folder_case_rejected(self):
        data = snapshot(entry(RX))
        data["folders"].append(snapshot(entry(RX), name="shared")["folders"][0])
        with self.assertRaises(ValueError):
            audit(data, policy())

    def test_empty_policy_rejected(self):
        with self.assertRaises(ValueError):
            audit(snapshot(), {"schema": 1, "folders": []})

    def test_invalid_policy_levels_rejected(self):
        data = policy()
        data["folders"][0]["rules"][0]["maximum"] = "Read"
        with self.assertRaises(ValueError):
            audit(snapshot(entry(RX)), data)

    def test_duplicate_rule_rejected(self):
        data = policy()
        data["folders"][0]["rules"].append(copy.deepcopy(data["folders"][0]["rules"][0]))
        with self.assertRaises(ValueError):
            audit(snapshot(entry(RX)), data)

    def test_error_partial_entries_rejected(self):
        with self.assertRaises(ValueError):
            audit(snapshot(entry(RX), status="error"), policy())

    def test_html_escapes_input_and_csv_escapes_formulas(self):
        result = [{"folder": "<script>bad</script>", "status": "REVIEW", "findings": [
            {"code": "EXCESS_ALLOW", "identity": "<img>", "detail": "<b>unsafe</b>"}]}]
        html = render_html(result)
        self.assertIn("&lt;script&gt;bad&lt;/script&gt;", html)
        self.assertNotIn("<script>bad</script>", html)
        self.assertIn("&lt;img&gt;", html)
        self.assertEqual(safe_cell(" =SUM(1,2)"), "' =SUM(1,2)")
        self.assertEqual(safe_cell("Shared"), "Shared")


if __name__ == "__main__":
    unittest.main()
