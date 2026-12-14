"""WSGI entry point for serving the MediFind Flask application with Gunicorn."""

from app import app, init_db

# Create the SQLite tables and seed the application's demo catalogue at startup.
init_db()
