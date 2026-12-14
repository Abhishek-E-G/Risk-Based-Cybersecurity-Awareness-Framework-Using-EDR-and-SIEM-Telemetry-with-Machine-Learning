#!/usr/bin/env bash
# Build script for Render (or any Linux host): installs deps, prepares static files and a clean demo database.
set -o errexit
pip install -r requirements.txt
python manage.py collectstatic --no-input
python manage.py migrate --no-input
python scripts/repopulate_clean_data.py
