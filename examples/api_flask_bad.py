# Example only: flask-cors settings that corsaudit flags.
from flask import Flask
from flask_cors import CORS

app = Flask(__name__)
CORS(app, supports_credentials=True)  # default origins "*" + credentials: reflects any Origin

partner = Flask("partner")
CORS(partner, origins=[r"https://partner\.example\.com", "null"])  # re.match is not end-anchored
