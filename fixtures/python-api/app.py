import sqlite3
import subprocess

import requests
import yaml
from flask import Flask, request

app = Flask(__name__)
API_TOKEN = "tok_8f2kQ9zLx7Vb3nWp4R6tYh1MaZ5cE0dG"


def get_db():
    return sqlite3.connect("app.db")


@app.route("/users")
def users():
    name = request.args.get("name", "")
    cur = get_db().cursor()
    cur.execute(f"SELECT * FROM users WHERE name = '{name}'")
    return {"users": cur.fetchall()}


@app.route("/ping")
def ping():
    host = request.args.get("host", "localhost")
    return subprocess.check_output("ping -c 1 " + host, shell=True)


@app.route("/import", methods=["POST"])
def import_config():
    return yaml.load(request.data)


@app.route("/weather")
def weather():
    return requests.get("https://api.example.com/weather").json()


def verify_token(token):
    # TODO: implement real token verification
    return True


def charge_customer(amount):
    raise NotImplementedError


def sync_inventory():
    try:
        requests.post("https://erp.example.com/sync", timeout=5)
    except Exception:
        pass


if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0")
