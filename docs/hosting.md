# Hosting Guide (free platforms)

Netlify / Vercel / GitHub Pages only serve static files and **cannot** run this Django app.
Use a host that runs Python. Two free options are covered below.

The upload package contains **no database, no `.env`, no `env/` folder and no ML model file**.
The host builds a clean demo database and trains the model itself, so no private data is uploaded.

---
## Option A - PythonAnywhere (recommended, free)

1. Create a free account at https://www.pythonanywhere.com (note your username, e.g. `yourname`).
2. **Files** tab -> upload `cyber-security_deploy.zip` to your home folder, then open a **Bash console** and run:
   ```bash
   unzip cyber-security_deploy.zip -d cyber-security
   cd cyber-security
   mkvirtualenv cyber --python=python3.11
   pip install -r requirements.txt
   ```
3. Create the settings file `~/cyber-security/.env` (type it in the console, do not upload your local one):
   ```bash
   cat > .env <<'ENV'
   DEBUG=False
   SECRET_KEY=PASTE-A-LONG-RANDOM-STRING
   ALLOWED_HOSTS=yourname.pythonanywhere.com
   CSRF_TRUSTED_ORIGINS=https://yourname.pythonanywhere.com
   DB_ENGINE=django.db.backends.sqlite3
   CELERY_TASK_ALWAYS_EAGER=True
   TELEMETRY_MODE=SYSMON
   TELEMETRY_INGEST_TOKEN=change-me
   ENV
   ```
   (Generate a key with: `python -c "import secrets; print(secrets.token_urlsafe(50))"`)
4. Build the app, still in the console:
   ```bash
   python manage.py collectstatic --no-input
   python manage.py migrate
   python scripts/repopulate_clean_data.py
   ```
5. **Web** tab -> *Add a new web app* -> *Manual configuration* -> Python 3.11, then set:
   - Source code: `/home/yourname/cyber-security`
   - Virtualenv: `/home/yourname/.virtualenvs/cyber`
   - Open the **WSGI configuration file** and replace its contents with:
     ```python
     import os, sys
     path = '/home/yourname/cyber-security'
     if path not in sys.path:
         sys.path.insert(0, path)
     os.environ['DJANGO_SETTINGS_MODULE'] = 'config.settings'
     from django.core.wsgi import get_wsgi_application
     application = get_wsgi_application()
     ```
6. Click **Reload**. Visit `https://yourname.pythonanywhere.com`.

Free accounts must press the "Run until 3 months from today" button in the Web tab to keep the site alive.

---
## Option B - Render (free web service)

1. Push the project to a GitHub repository (the `.gitignore` already excludes `.env`, `env/` and databases).
2. Render -> New -> Web Service -> connect the repo, Runtime = **Python 3**.
3. Build command: `./build.sh`      Start command: `gunicorn config.wsgi:application`
4. Environment variables: `DEBUG=False`, `SECRET_KEY`, `ALLOWED_HOSTS=<your-app>.onrender.com`,
   `CSRF_TRUSTED_ORIGINS=https://<your-app>.onrender.com`, `PYTHON_VERSION=3.11.9`.
5. Note: the free service sleeps after ~15 min idle (about 1 min to wake) and its disk is wiped on every
   restart/deploy, so the demo data is rebuilt by `build.sh` each time and **changes made on the site are lost**.

---
## After the first deploy - do these

- **Change the default passwords** (they are public in `docs/users_and_access_control.md`):
  ```bash
  python manage.py changepassword admin
  python manage.py changepassword sec_admin
  python manage.py changepassword sec_analyst
  ```
  Sample users (alice, rahul, priya, bob, sneha, david, meera, karthik) also use `UserPassword123!`; change or remove them for a public site.
- Never commit or upload `.env`. Use `.env.example` as the template.
- Live Sysmon / Wazuh collection points at your own machine (`127.0.0.1`), so a hosted copy shows the sample data only.
- To reset the demo data at any time: `python scripts/repopulate_clean_data.py`
- Do **not** use the Correlate/scenario commands on the hosted copy unless you want extra incidents (see the data-consistency notes).
