from flask import Flask, jsonify, request

from scanner.fetcher import FetchError, UnsafeURLError, fetch

app = Flask(__name__)


@app.post("/api/scan")
def scan():
    data = request.get_json(silent=True) or {}
    url = data.get("url", "")

    try:
        result = fetch(url)
    except UnsafeURLError as e:
        return jsonify({"error": str(e)}), 400
    except FetchError as e:
        return jsonify({"error": str(e)}), 502

    # for now this just returns what was fetched;
    # the security checks get added in the next steps
    return jsonify({
        "requested_url": result.requested_url,
        "final_url": result.final_url,
        "status_code": result.status_code,
        "redirect_chain": result.redirect_chain,
        "headers": result.headers,
        "set_cookies": result.set_cookies,
    })


if __name__ == "__main__":
    app.run(debug=True)
