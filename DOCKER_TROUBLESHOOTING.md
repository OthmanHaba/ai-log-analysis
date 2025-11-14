# Docker Troubleshooting Guide

## Common Issues and Solutions

### 1. ✅ FIXED: "ModuleNotFoundError: No module named 'pandas'" or psutil build errors

**Problem**: The `python:3.10-slim` base image doesn't include build tools (gcc, g++) needed to compile some Python packages like `psutil`.

**Solution**: ✅ Already fixed in the updated Dockerfile! The Dockerfile now:
- Installs gcc, g++, python3-dev
- Installs all Python packages
- Removes build tools to keep image small

**To apply the fix**:
```bash
# Clean up old containers and images
docker-compose down
docker rmi threat-ai-api threat-ai-dashboard

# Rebuild with the fix
docker-compose up --build
```

---

### 2. Port Already in Use

**Problem**: Ports 8000 or 3000 are already in use by another application.

**Solution**: Change the ports in `docker-compose.yml`

```yaml
services:
  api:
    ports:
      - "8080:8000"  # Change host port from 8000 to 8080

  dashboard:
    ports:
      - "3001:3000"  # Change host port from 3000 to 3001
```

Then access:
- API: http://localhost:8080
- Dashboard: http://localhost:3001

---

### 3. Container Fails to Start

**Check logs**:
```bash
docker-compose logs api
docker-compose logs dashboard
```

**Common causes**:
- Missing models → Will be auto-generated on first run
- Port conflicts → See solution #2
- Out of memory → Increase Docker memory limit (Settings → Resources)

---

### 4. "Cannot connect to Docker daemon"

**Solution**:
```bash
# Make sure Docker Desktop is running
# On macOS: Start Docker Desktop app

# Or restart Docker
docker restart
```

---

### 5. Build Takes Too Long

**First build**: 3-5 minutes (downloads base images, installs dependencies)
**Subsequent builds**: 10-30 seconds (uses cache)

**To speed up**:
```bash
# Use BuildKit (faster builds)
export DOCKER_BUILDKIT=1
docker-compose up --build
```

---

### 6. Out of Disk Space

**Check Docker disk usage**:
```bash
docker system df
```

**Clean up**:
```bash
# Remove unused images, containers, volumes
docker system prune -a

# Remove specific containers
docker-compose down -v
```

---

### 7. Model Training Fails in Container

**Check container logs**:
```bash
docker-compose logs -f api
```

**If you see training errors**, train models locally first:
```bash
# On your host machine
pip install -r requirements.txt
bash scripts/generate_data.sh
bash scripts/train_models.sh

# Then restart Docker (will use existing models)
docker-compose restart api
```

---

### 8. Dashboard Not Loading

**Check if container is running**:
```bash
docker-compose ps
```

**If dashboard container is not running**:
```bash
# Check logs
docker-compose logs dashboard

# Rebuild just dashboard
docker-compose up --build dashboard
```

**If browser shows "connection refused"**:
- Wait 10-15 seconds after starting (dashboard needs to build)
- Check http://localhost:3000 (not https)
- Try clearing browser cache

---

### 9. API Returns 503 "Model not loaded"

**Solution**: Models are still training or failed to train

```bash
# Check API logs
docker-compose logs -f api

# Should see:
# "✓ Models trained successfully!"

# If training failed, check data generation:
docker-compose exec api ls -la data/raw/

# If models exist but not loading:
docker-compose exec api ls -la models/

# Should see:
# - isolation_forest.joblib
# - xgboost_model.joblib
# - feature_pipeline.joblib
```

---

### 10. "version is obsolete" Warning

**Warning message**:
```
WARN: the attribute `version` is obsolete
```

**Solution**: This is just a warning, not an error. To fix:

Edit `docker-compose.yml` and remove the first line:
```yaml
version: '3.8'  # Remove this line
```

Or ignore it - it doesn't affect functionality.

---

### 11. Permission Denied Errors

**On Linux**, you might need:
```bash
# Add user to docker group
sudo usermod -aG docker $USER

# Log out and back in, then:
docker-compose up --build
```

---

### 12. Completely Start Over

**Nuclear option** (removes everything):
```bash
# Stop all containers
docker-compose down -v

# Remove all Docker images
docker rmi $(docker images -q threat-ai-*)

# Remove all unused Docker resources
docker system prune -a -f

# Rebuild from scratch
docker-compose up --build
```

---

## Debugging Tips

### Access Container Shell
```bash
# API container
docker-compose exec api bash

# Inside container, check:
ls models/              # Should have .joblib files
python3 --version       # Should be 3.10.x
pip list                # Check installed packages
```

### View Real-time Logs
```bash
# All services
docker-compose logs -f

# Just API
docker-compose logs -f api | grep -i error

# Just dashboard
docker-compose logs -f dashboard
```

### Check Container Resource Usage
```bash
docker stats
```

### Test API from Inside Container
```bash
docker-compose exec api bash

# Inside container:
curl localhost:8000/health
curl localhost:8000/model/info
```

---

## Alternative: Skip Docker, Run Locally

If Docker continues to have issues:

```bash
# 1. Create virtual environment
python3 -m venv venv
source venv/bin/activate

# 2. Install dependencies
pip install -r requirements.txt

# 3. Generate data and train
bash scripts/quickstart.sh

# 4. In separate terminals:
# Terminal 1 - API:
python -m uvicorn src.api.main:app --port 8000

# Terminal 2 - Dashboard:
cd dashboard && npm install && npm start
```

---

## Still Having Issues?

1. Check Docker Desktop is running and has enough resources:
   - Settings → Resources → Memory: At least 4GB
   - Settings → Resources → Disk: At least 20GB free

2. Update Docker Desktop to latest version

3. Check the main documentation:
   - `README.md` - General guide
   - `DOCKER_SETUP.md` - Docker-specific guide
   - `SETUP.md` - Manual setup guide

4. Open a GitHub issue with:
   - Full error message
   - Output of `docker-compose logs`
   - Output of `docker version`
   - Your operating system

---

## Quick Health Check

After starting containers, run:

```bash
# Wait 30 seconds for startup, then:
bash TEST_DOCKER.sh
```

This will test all endpoints and confirm everything is working.

---

**Most Common Fix**: If you're seeing build errors, just run:
```bash
docker-compose down
docker-compose up --build
```

The updated Dockerfile should handle everything automatically! 🎉
