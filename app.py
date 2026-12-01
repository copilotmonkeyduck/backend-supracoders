import os
import sqlite3
from flask import Flask, jsonify, request, session
from db import Database, hash_password, populate_database, verify_password

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "local-dev-secret")
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

db = Database(os.environ.get("DB_PATH", "crud.db"))
if not db.read("users"):
        populate_database(db)


@app.after_request
def add_cors_headers(response):
        origin = request.headers.get("Origin")
        if origin:
                response.headers["Access-Control-Allow-Origin"] = origin
                response.headers["Access-Control-Allow-Credentials"] = "true"
                response.headers["Access-Control-Allow-Headers"] = "Content-Type"
                response.headers["Access-Control-Allow-Methods"] = "GET, POST, PUT, PATCH, DELETE, OPTIONS"
        return response


@app.route("/api/<path:_>", methods=["OPTIONS"])
def handle_preflight(_):
        return "", 204


def safe_user(user):
        return {
                "id": user["id"],
                "first_name": user["first_name"],
                "last_name": user["last_name"],
                "username": user["username"],
        }


def parse_record(data):
        name = str(data.get("name", "")).strip()
        description = str(data.get("description", "")).strip()
        if not name or not description:
                return None, "Name and description are required."
        try:
                quantity = int(data.get("quantity", 0))
        except (TypeError, ValueError):
                return None, "Quantity must be an integer."
        if quantity < 0:
                return None, "Quantity cannot be negative."
        return {"name": name, "description": description, "quantity": quantity}, None


def add_owners(records):
        usernames = {u["id"]: u["username"] for u in db.read("users")}
        for record in records:
                record["owner_username"] = usernames.get(record["user_id"], "unknown")
        return records


@app.post("/api/auth/register")
def register():
        data = request.get_json() or {}
        first_name = str(data.get("first_name", "")).strip()
        last_name = str(data.get("last_name", "")).strip()
        username = str(data.get("username", "")).strip()
        password = str(data.get("password", ""))
        if not first_name or not last_name or not username or not password:
                return jsonify({"error": "All fields are required."}), 400
        try:
                user_id = db.create(
                        "users",
                        {
                                "first_name": first_name,
                                "last_name": last_name,
                                "username": username,
                                "password_hash": hash_password(password),
                        },
                )
        except sqlite3.IntegrityError:
                return jsonify({"error": "Username is already taken."}), 409
        session["user_id"] = user_id
        user = db.read("users", {"id": user_id})[0]
        return jsonify({"user": safe_user(user)}), 201


@app.post("/api/auth/login")
def login():
        data = request.get_json() or {}
        username = str(data.get("username", "")).strip()
        password = str(data.get("password", ""))
        matches = db.read("users", {"username": username})
        if not matches or not verify_password(matches[0]["password_hash"], password):
                return jsonify({"error": "Invalid username or password."}), 401
        session["user_id"] = matches[0]["id"]
        return jsonify({"user": safe_user(matches[0])}), 200


@app.post("/api/auth/logout")
def logout():
        session.clear()
        return jsonify({"ok": True}), 200


@app.get("/api/auth/me")
def me():
        user_id = session.get("user_id")
        if not user_id:
                return jsonify({"user": None}), 200
        matches = db.read("users", {"id": user_id})
        if not matches:
                session.clear()
                return jsonify({"user": None}), 200
        return jsonify({"user": safe_user(matches[0])}), 200


@app.get("/api/records")
def list_all():
        return jsonify({"records": add_owners(db.read("records"))}), 200


@app.get("/api/records/mine")
def list_mine():
        user_id = session.get("user_id")
        if not user_id:
                return jsonify({"error": "Login required."}), 401
        rows = db.read("records", {"user_id": user_id})
        return jsonify({"records": add_owners(rows)}), 200


@app.get("/api/records/<int:record_id>")
def get_one(record_id):
        rows = db.read("records", {"id": record_id})
        if not rows:
                return jsonify({"error": "Record not found."}), 404
        return jsonify({"record": add_owners(rows)[0]}), 200


@app.post("/api/records")
def create_one():
        user_id = session.get("user_id")
        if not user_id:
                return jsonify({"error": "Login required."}), 401
        payload, err = parse_record(request.get_json() or {})
        if err:
                return jsonify({"error": err}), 400
        payload["user_id"] = user_id
        record_id = db.create("records", payload)
        row = add_owners(db.read("records", {"id": record_id}))[0]
        return jsonify({"record": row}), 201


@app.route("/api/records/<int:record_id>", methods=["PUT", "PATCH"])
def update_one(record_id):
        user_id = session.get("user_id")
        if not user_id:
                return jsonify({"error": "Login required."}), 401
        payload, err = parse_record(request.get_json() or {})
        if err:
                return jsonify({"error": err}), 400
        rows = db.read("records", {"id": record_id})
        if not rows:
                return jsonify({"error": "Record not found."}), 404
        if rows[0]["user_id"] != user_id:
                return jsonify({"error": "You can only edit your own records."}), 403
        db.update("records", record_id, payload)
        row = add_owners(db.read("records", {"id": record_id}))[0]
        return jsonify({"record": row}), 200


@app.delete("/api/records/<int:record_id>")
def delete_one(record_id):
        user_id = session.get("user_id")
        if not user_id:
                return jsonify({"error": "Login required."}), 401
        rows = db.read("records", {"id": record_id})
        if not rows:
                return jsonify({"error": "Record not found."}), 404
        if rows[0]["user_id"] != user_id:
                return jsonify({"error": "You can only delete your own records."}), 403
        db.delete("records", record_id)
        return jsonify({"deleted_id": record_id}), 200


if __name__ == "__main__":
        app.run(host="127.0.0.1", port=5000, debug=True)
