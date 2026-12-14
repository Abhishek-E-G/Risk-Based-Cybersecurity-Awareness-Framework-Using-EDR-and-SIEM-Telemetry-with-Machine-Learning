# Deployment & Operations Guide

## 1. System Requirements
- **Operating System**: Linux (Ubuntu 22.04 LTS / Debian 12 / RHEL 9) or Windows Server / Windows 10/11.
- **Python**: Version 3.11+.
- **Database**: PostgreSQL 15+ (Production) or SQLite 3 (Development).
- **Cache & Broker**: Redis 7.0+.
- **Memory**: Minimum 4 GB RAM (8 GB recommended with full Wazuh stack).
- **Disk**: 20 GB free space for database and telemetry logs.

## 2. Docker Compose Deployment
```bash
# 1. Clone repository
git clone <repo-url> cyber_awareness
cd cyber_awareness

# 2. Configure environment
cp .env.example .env
# Edit .env with production passwords and SECRET_KEY

# 3. Build and launch services
docker-compose up -d --build

# 4. Apply migrations and seed data
docker-compose exec web python manage.py migrate
docker-compose exec web python scripts/seed_demo_data.py

# 5. Access application
# Open browser at http://localhost
```

## 3. Celery Background Worker
When running outside Docker:
```bash
# Terminal 1: Celery Worker
celery -A config worker --loglevel=info --concurrency=2

# Terminal 2: Celery Beat (Periodic Tasks)
celery -A config beat --loglevel=info
```
In local development mode without Redis, set `CELERY_TASK_ALWAYS_EAGER=True` in `.env` to execute background tasks synchronously in-process.

