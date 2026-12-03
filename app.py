import csv
import io
import os
import secrets
from flask import Flask, render_template, request, jsonify, redirect, url_for, flash, Response

from database import init_db, save_analysis, fetch_history, clear_history
from analyzer import analyze_password

app = Flask(__name__)
app.secret_key = os.environ.get("ENTROSHIELD_SECRET_KEY") or secrets.token_hex(32)

init_db()


@app.route("/health")
def health():
    return jsonify({"status": "ok", "service": "EntroShield"})


@app.route("/", methods=["GET", "POST"])
def index():
    result = None
    if request.method == "POST":
        pw = request.form.get("password", "")
        save_flag = request.form.get("save_log") == "on"
        analysis = analyze_password(pw)
        if not analysis["valid"]:
            flash(analysis["error"], "danger")
        else:
            result = analysis
            if save_flag:
                save_analysis(analysis)
                flash("Assessment logged safely (plaintext password is never stored).", "success")
    return render_template("index.html", active_page="analyzer", result=result)


@app.route("/api/analyze", methods=["POST"])
def api_analyze():
    data = request.get_json(silent=True) or {}
    pw = data.get("password", "")
    save_flag = bool(data.get("save_log", False))
    analysis = analyze_password(pw)
    if not analysis["valid"]:
        return jsonify({"success": False, "error": analysis["error"]}), 400
    if save_flag:
        save_analysis(analysis)
    return jsonify({"success": True, "data": analysis})


@app.route("/history", methods=["GET", "POST"])
def history():
    if request.method == "POST" and request.form.get("action") == "clear":
        clear_history()
        flash("Analysis history cleared.", "info")
        return redirect(url_for("history"))
    records = fetch_history()
    return render_template("history.html", active_page="history", records=records)


@app.route("/history/export.csv")
def export_history_csv():
    records = fetch_history(limit=500)
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow([
        "ID", "Masked Reference", "Length", "Entropy (bits)",
        "Score (0-100)", "Strength", "Est. Crack Time", "Findings", "Analyzed At"
    ])
    for r in records:
        writer.writerow([
            r["id"], r["password_mask"], r["length"], r["entropy_bits"],
            r["score"], r["strength_label"], r["crack_time_estimate"],
            r["findings"], r["analyzed_at"]
        ])
    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=entroshield_audit_report.csv"}
    )


@app.route("/methodology")
def methodology():
    return render_template("methodology.html", active_page="methodology")


if __name__ == "__main__":
    print("EntroShield running at http://127.0.0.1:5000")
    app.run(host="127.0.0.1", port=5000, debug=False)
