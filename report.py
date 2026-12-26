"""Render the same audit results as an HTML report and a CSV file."""
import csv
from html import escape

STYLES = """
:root { color-scheme: light; font-family: system-ui, sans-serif; color: #202832; background: #f4f6f8; }
body { margin: 0 auto; padding: 32px 24px; max-width: 1040px; }
h1 { font-size: 28px; margin: 0 0 8px; }
.subtitle { color: #52606b; margin: 0 0 24px; }
.summary { display: grid; grid-template-columns: repeat(auto-fit,minmax(130px,1fr)); gap: 12px; margin: 20px 0; }
.card { background: white; border: 1px solid #dce2e7; border-radius: 8px; padding: 16px; }
.card strong { display: block; font-size: 27px; margin-top: 5px; }
.table-wrap { overflow-x: auto; background: white; border: 1px solid #dce2e7; border-radius: 8px; }
table { border-collapse: collapse; width: 100%; text-align: left; min-width: 650px; }
th, td { padding: 12px 15px; border-bottom: 1px solid #e5e9ed; vertical-align: top; }
th { color: #52606b; font-size: 13px; background: #f8fafb; }
tr:last-child td { border-bottom: none; }
.badge { display: inline-block; border-radius: 4px; font-size: 12px; font-weight: 700; padding: 4px 8px; }
.pass { color: #125b37; background: #e4f4ea; }
.review { color: #825000; background: #fff2d9; }
.error { color: #98312d; background: #fbe6e5; }
ul { margin: 0; padding-left: 18px; }
li + li { margin-top: 7px; }
.note { color: #52606b; line-height: 1.55; font-size: 14px; }
code { font-size: .88em; overflow-wrap: anywhere; }
"""


def render_html(results):
    counts = {status: sum(row["status"] == status for row in results)
              for status in ("PASS", "REVIEW", "ERROR")}
    cards = "".join(f'<div class="card">{name}<strong>{count}</strong></div>'
                    for name, count in [("Folders", len(results)),
                                        ("Pass", counts["PASS"]),
                                        ("Review", counts["REVIEW"]),
                                        ("Error", counts["ERROR"])])
    rows = []
    for row in results:
        items = row["findings"]
        details = "<ul>" + "".join(
            f"<li><code>{escape(i['code'])}</code> "
            f"{escape(i['identity'])}: {escape(i['detail'])}</li>"
            for i in items) + "</ul>" if items else "No policy exceptions found"
        status = row["status"]
        rows.append(f"<tr><td>{escape(row['folder'])}</td>"
                    f'<td><span class="badge {status.lower()}">{status}</span></td>'
                    f"<td>{details}</td></tr>")
    return f"""<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Folder permissions audit</title><style>{STYLES}</style></head>
<body><main><h1>Folder permissions audit</h1>
<p class="subtitle">NTFS snapshot compared with a configured permission policy</p>
<section class="summary" aria-label="Audit summary">{cards}</section>
<div class="table-wrap"><table>
<thead><tr><th scope="col">Folder</th><th scope="col">Status</th><th scope="col">Findings</th></tr></thead>
<tbody>{''.join(rows)}</tbody></table></div>
<p class="note">PASS means the configured ACL-entry rules matched. It does not prove
effective user access. Group membership, share permissions, and Windows access
checks are outside this report. Unreadable or missing folders are errors.</p>
</main></body></html>
"""


def safe_cell(value):
    # Prevent spreadsheet formulas if a future policy contains hostile text.
    return "'" + value if value.lstrip().startswith(("=", "+", "-", "@")) else value


def write_reports(results, output_dir):
    html_path = output_dir / "audit.html"
    csv_path = output_dir / "audit.csv"
    output_dir.mkdir(parents=True, exist_ok=True)
    if html_path.exists() or csv_path.exists():
        raise FileExistsError("Report already exists; choose a new output directory")
    # Exclusive creation avoids overwriting a previous audit.
    with html_path.open("x", encoding="utf-8") as report:
        report.write(render_html(results))
    with csv_path.open("x", encoding="utf-8", newline="") as report:
        writer = csv.writer(report, lineterminator="\n")
        writer.writerow(("Folder", "Status", "Identity", "Code", "Detail"))
        for row in results:
            for item in row["findings"] or [{"identity": "", "code": "", "detail": ""}]:
                writer.writerow([safe_cell(v) for v in (
                    row["folder"], row["status"], item["identity"], item["code"], item["detail"])])
