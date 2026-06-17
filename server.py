"""
Flask API server za PDF Malware Detection System.
Endpoints:
  POST /analyze  - upload i analiza PDF-a
  GET  /demo     - pokreće analizu nad demo fajlovima
  GET  /health   - health check
"""

from flask import Flask, request, jsonify
from flask_cors import CORS
import os
import tempfile
import json
from analyzer import analyze_pdf

app = Flask(__name__)
CORS(app)

DEMO_DIR = os.path.join(os.path.dirname(__file__), "demo_pdfs")


@app.route("/health")
def health():
    return jsonify({"status": "ok", "version": "1.0"})


@app.route("/analyze", methods=["POST"])
def analyze():
    if "file" not in request.files:
        return jsonify({"error": "Nema fajla u zahtevu"}), 400

    f = request.files["file"]
    if not f.filename.lower().endswith(".pdf"):
        return jsonify({"error": "Samo PDF fajlovi su podržani"}), 400

    with tempfile.NamedTemporaryFile(suffix=".pdf", delete=False) as tmp:
        f.save(tmp.name)
        tmp_path = tmp.name

    try:
        result = analyze_pdf(tmp_path)
        return jsonify(result.to_dict())
    except Exception as e:
        return jsonify({"error": str(e)}), 500
    finally:
        os.unlink(tmp_path)


@app.route("/demo")
def demo():
    results = {}
    for name in ["benign_demo.pdf", "malicious_demo.pdf"]:
        path = os.path.join(DEMO_DIR, name)
        if os.path.exists(path):
            try:
                r = analyze_pdf(path)
                results[name] = r.to_dict()
            except Exception as e:
                results[name] = {"error": str(e)}
        else:
            results[name] = {"error": "Demo fajl nije pronađen. Pokrenite demo_generator.py"}
    return jsonify(results)


if __name__ == "__main__":
    app.run(debug=True, port=5050)
