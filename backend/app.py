from flask import Flask, jsonify, request

from scanner.fetcher import FetchError, UnsafeURLError
from scanner.scan import scan

app = Flask(__name__)


@app.post("/api/scan")
def scan_site():
    data = request.get_json(silent=True) or {}
    url = data.get("url", "")

    try:
        report = scan(url)
    except UnsafeURLError as e:
        return jsonify({"error": str(e)}), 400
    except FetchError as e:
        return jsonify({"error": str(e)}), 502

    return jsonify(report)


if __name__ == "__main__":
    app.run(debug=True)
