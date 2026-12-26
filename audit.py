"""Compare folder ACL snapshots with a small, configurable policy."""
import argparse
import json
import re
import sys
from pathlib import Path

from report import write_reports

# Values from System.Security.AccessControl.FileSystemRights.
SYNC = 1048576
RIGHTS = {"None": 0, "Read": 131209, "ReadAndExecute": 131241,
          "Modify": 197055, "FullControl": 2032127}
SID = re.compile(r"S-1(?:-[0-9]+)+\Z")
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_. -]{0,63}\Z")


def check(condition, message):
    if not condition:
        raise ValueError(message)


def valid_name(value):
    return isinstance(value, str) and NAME.fullmatch(value) is not None


def valid_sid(value):
    return isinstance(value, str) and SID.fullmatch(value) is not None


def read_json(path):
    # PowerShell 5.1 may write UTF-8 with a BOM.
    with open(path, encoding="utf-8-sig") as source:
        return json.load(source)


def validate_snapshot(data):
    check(isinstance(data, dict) and type(data.get("schema")) is int and data["schema"] == 1,
          "Snapshot must have schema 1")
    folders = data.get("folders")
    check(isinstance(folders, list), "Snapshot folders must be a list")
    seen = set()
    for folder in folders:
        check(isinstance(folder, dict), "Invalid snapshot folder")
        name = folder.get("name")
        check(valid_name(name) and name.casefold() not in seen, "Invalid or duplicate folder name")
        seen.add(name.casefold())
        check(folder.get("status") in ("ok", "error"), f"{name}: invalid status")
        entries = folder.get("entries")
        check(isinstance(entries, list), f"{name}: entries must be a list")
        if folder["status"] == "error":
            check(not entries, f"{name}: error snapshot must not contain partial entries")
        for entry in entries:
            check(isinstance(entry, dict) and valid_sid(entry.get("sid")),
                  f"{name}: invalid SID")
            mask = entry.get("mask")
            check(type(mask) is int and 0 <= mask <= 0xFFFFFFFF,
                  f"{name}: invalid access mask")
            check(entry.get("type") in ("Allow", "Deny"), f"{name}: invalid entry type")
            check(type(entry.get("inherited")) is bool and type(entry.get("inherit_only")) is bool,
                  f"{name}: inheritance flags must be booleans")
    return {folder["name"]: folder for folder in folders}


def validate_policy(data):
    check(isinstance(data, dict) and type(data.get("schema")) is int and data["schema"] == 1,
          "Policy must have schema 1")
    folders = data.get("folders")
    check(isinstance(folders, list) and folders, "Policy must list at least one folder")
    result = {}
    for folder in folders:
        check(isinstance(folder, dict), "Invalid policy folder")
        name = folder.get("name")
        check(valid_name(name) and name.casefold() not in {n.casefold() for n in result}, "Invalid or duplicate policy folder")
        rules = folder.get("rules")
        check(isinstance(rules, list) and rules, f"{name}: at least one rule required")
        seen = set()
        for rule in rules:
            check(isinstance(rule, dict) and valid_sid(rule.get("sid")),
                  f"{name}: invalid policy SID")
            check(rule["sid"] not in seen, f"{name}: duplicate policy SID")
            seen.add(rule["sid"])
            minimum, maximum = rule.get("minimum"), rule.get("maximum")
            check(isinstance(minimum, str) and minimum in RIGHTS and
                  isinstance(maximum, str) and maximum in RIGHTS,
                  f"{name}: unknown permission level")
            check(RIGHTS[minimum] & ~RIGHTS[maximum] == 0,
                  f"{name}: minimum exceeds maximum")
            check(valid_name(rule.get("label")), f"{name}: invalid label")
        result[name] = rules
    return result


def aggregate(entries, sid):
    allow = deny = 0
    for entry in entries:
        # Inherit-only entries apply to descendants, not this folder.
        if entry["sid"] != sid or entry["inherit_only"]:
            continue
        if entry["type"] == "Allow":
            allow |= entry["mask"]
        else:
            deny |= entry["mask"]
    return allow, deny


def finding(folder, identity, code, detail):
    return {"folder": folder, "identity": identity, "code": code, "detail": detail}


def audit(snapshot, policy):
    folders = validate_snapshot(snapshot)
    expected = validate_policy(policy)
    results = []
    for name, rules in expected.items():
        issues = []
        folder = folders.get(name)
        if folder is None:
            issues.append(finding(name, "", "MISSING_FOLDER", "No snapshot supplied"))
            status = "ERROR"
        elif folder["status"] != "ok":
            issues.append(finding(name, "", "UNREADABLE", "ACL could not be collected"))
            status = "ERROR"
        else:
            for rule in rules:
                minimum = RIGHTS[rule["minimum"]]
                maximum = RIGHTS[rule["maximum"]]
                # Windows adds Synchronize to ordinary allow entries automatically.
                if maximum:
                    maximum |= SYNC
                allow, deny = aggregate(folder["entries"], rule["sid"])
                missing = minimum & ~allow
                excess = allow & ~maximum
                overlap = minimum & deny
                label = rule["label"]
                if missing:
                    issues.append(finding(name, label, "MISSING_ALLOW",
                                          f"Required bits absent: 0x{missing:X}"))
                if excess:
                    issues.append(finding(name, label, "EXCESS_ALLOW",
                                          f"Allow bits outside policy: 0x{excess:X}"))
                if overlap:
                    issues.append(finding(name, label, "DENY_OVERLAP",
                                          f"Deny overlaps required bits: 0x{overlap:X}"))
            monitored = {rule["sid"] for rule in rules}
            # Unknown trustees are not automatically wrong, but deserve review.
            unknown = {e["sid"] for e in folder["entries"]
                       if e["sid"] not in monitored and not e["inherit_only"]}
            if unknown:
                issues.append(finding(name, "", "UNLISTED_TRUSTEES",
                                      f"{len(unknown)} trustee(s) have no policy rule"))
            status = "REVIEW" if issues else "PASS"
        results.append({"folder": name, "status": status, "findings": issues})
    for name in sorted(folders.keys() - expected.keys()):
        results.append({"folder": name, "status": "REVIEW", "findings": [
            finding(name, "", "UNEXPECTED_FOLDER", "No policy for snapshot folder")]})
    return results


def main(argv=None):
    parser = argparse.ArgumentParser(description="Audit exported Windows folder ACLs")
    parser.add_argument("snapshot", type=Path)
    parser.add_argument("policy", type=Path)
    parser.add_argument("--output-dir", type=Path, help="Write HTML and CSV reports here")
    args = parser.parse_args(argv)
    try:
        results = audit(read_json(args.snapshot), read_json(args.policy))
        for row in results:
            print(f"{row['status']:6} {row['folder']}")
            for item in row["findings"]:
                print(f"       {item['code']}: {item['identity']} {item['detail']}".rstrip())
        counts = {s: sum(row["status"] == s for row in results)
                  for s in ("PASS", "REVIEW", "ERROR")}
        print(f"Folders: {len(results)} | Pass: {counts['PASS']} | "
              f"Review: {counts['REVIEW']} | Error: {counts['ERROR']}")
        if args.output_dir:
            write_reports(results, args.output_dir)
            print(f"Reports saved to {args.output_dir}")
        if counts["ERROR"]:
            return 2
        return 1 if counts["REVIEW"] else 0
    except (OSError, ValueError) as error:
        print(f"Audit could not complete: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
