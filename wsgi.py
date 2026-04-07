# wsgi.py — Gunicorn entry point for Render deployment
import os
os.environ.setdefault("IS_CLOUD", "true")

from detector import DNSDetector
from api import app, init_app

# Initialise detector and inject into Flask
detector = DNSDetector()
init_app(detector)

application = app
