"""
Prodigy InfoTech - Task-05: Network Packet Analyzer (Web App)

Flask backend that serves the UI and controls packet capture.
"""

import json
import os

from flask import Flask, jsonify, request, send_from_directory

from sniffer_core import PacketSniffer, SCAPY_AVAILABLE

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
FRONTEND_DIR = os.path.join(BASE_DIR, "frontend")

app = Flask(__name__, static_folder=None)
sniffer = PacketSniffer()


@app.after_request
def add_cors_headers(response):
    response.headers["Access-Control-Allow-Origin"] = "*"
    response.headers["Access-Control-Allow-Headers"] = "Content-Type"
    response.headers["Access-Control-Allow-Methods"] = "GET, POST, DELETE, OPTIONS"
    return response


@app.route("/api/health")
def api_health():
    return jsonify({"ok": True, "scapy_available": SCAPY_AVAILABLE})


@app.route("/api/status")
def api_status():
    return jsonify(sniffer.get_status())


@app.route("/api/start", methods=["POST", "OPTIONS"])
def api_start():
    if request.method == "OPTIONS":
        return ("", 204)

    data = request.get_json(silent=True) or {}
    if not data.get("consent"):
        return jsonify(
            {"error": "You must confirm authorized use before starting capture."}
        ), 400

    demo_mode = bool(data.get("demo_mode", False))
    interface = (data.get("interface") or "").strip() or None
    bpf_filter = (data.get("filter") or "").strip() or None

    try:
        status = sniffer.start(
            consent=True,
            demo_mode=demo_mode,
            interface=interface,
            bpf_filter=bpf_filter,
        )
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:
        return jsonify({"error": f"Could not start capture: {exc}"}), 500

    return jsonify(status)


@app.route("/api/stop", methods=["POST", "OPTIONS"])
def api_stop():
    if request.method == "OPTIONS":
        return ("", 204)

    status = sniffer.stop()
    return jsonify(status)


@app.route("/api/packets")
def api_packets():
    since = request.args.get("since", 0, type=int)
    packets = sniffer.get_packets(since_id=max(0, since))
    return jsonify({"packets": packets})


@app.route("/api/packets", methods=["DELETE", "OPTIONS"])
def api_clear_packets():
    if request.method == "OPTIONS":
        return ("", 204)

    if sniffer.running:
        return jsonify({"error": "Stop capture before clearing packets."}), 400

    try:
        sniffer.clear_packets()
    except RuntimeError as exc:
        return jsonify({"error": str(exc)}), 400

    return jsonify({"ok": True})


@app.route("/api/packets/export")
def api_export_packets():
    packets = sniffer.export_packets()
    if not packets:
        return jsonify({"error": "No packets captured yet."}), 404

    payload = json.dumps(packets, indent=2)
    response = app.response_class(payload, mimetype="application/json")
    response.headers["Content-Disposition"] = "attachment; filename=packets.json"
    return response


@app.route("/")
def index():
    return send_from_directory(FRONTEND_DIR, "index.html")


@app.route("/<path:filename>")
def frontend_assets(filename):
    return send_from_directory(FRONTEND_DIR, filename)


if __name__ == "__main__":
    print("NetScope running at http://127.0.0.1:5003")
    print("Open that URL in your browser (do not open index.html directly).")
    if SCAPY_AVAILABLE:
        print("Live capture requires administrator privileges and Npcap on Windows.")
    else:
        print("Scapy not found — demo mode will be used for simulated packets.")
    print("FOR EDUCATIONAL / AUTHORIZED USE ONLY")
    app.run(debug=True, host="127.0.0.1", port=5003, use_reloader=False)
