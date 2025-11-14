# Docker Setup Guide

## Quick Start (Recommended)

The Docker setup now automatically generates data and trains models on first run!

```bash
# Start everything (auto-trains models on first run)
docker-compose up --build
```

The API container will:
1. ✅ Check if models exist
2. ✅ Generate synthetic data if needed (~10,500 events)
3. ✅ Train models if needed (~30 seconds)
4. ✅ Start the API server

**First run**: Takes ~2-3 minutes (includes model training)
**Subsequent runs**: Starts immediately (uses existing models)

---

## Access Points

Once running, access:

- **API**: http://localhost:8000
- **API Docs**: http://localhost:8000/docs (interactive Swagger UI)
- **Dashboard**: http://localhost:3000
- **Health Check**: http://localhost:8000/health
- **Metrics**: http://localhost:8001/metrics

---

## Alternative: Pre-train Models Locally

If you prefer to train models before Docker:

```bash
# 1. Install Python dependencies
pip install -r requirements.txt

# 2. Generate data
bash scripts/generate_data.sh

# 3. Train models
bash scripts/train_models.sh

# 4. Start Docker (will use existing models)
docker-compose up --build
```

---

## Docker Commands

### Start Services
```bash
# Start in foreground (see logs)
docker-compose up

# Start in background
docker-compose up -d

# Rebuild and start
docker-compose up --build
```

### Stop Services
```bash
# Stop services
docker-compose down

# Stop and remove volumes
docker-compose down -v
```

### View Logs
```bash
# All services
docker-compose logs -f

# API only
docker-compose logs -f api

# Dashboard only
docker-compose logs -f dashboard
```

### Restart Services
```bash
# Restart all
docker-compose restart

# Restart API only
docker-compose restart api
```

---

## Volume Mounts

The docker-compose.yml mounts these directories:

- `./models` → `/app/models` (trained models)
- `./data` → `/app/data` (training data)
- `./logs` → `/app/logs` (application logs)

This means:
✅ Models persist between container restarts
✅ Data is accessible from host
✅ Logs can be inspected outside container

---

## Troubleshooting

### Port Already in Use

If ports 8000 or 3000 are already in use:

**Edit docker-compose.yml**:
```yaml
services:
  api:
    ports:
      - "8080:8000"  # Change 8000 to 8080
  dashboard:
    ports:
      - "3001:3000"  # Change 3000 to 3001
```

### Container Fails to Start

Check logs:
```bash
docker-compose logs api
```

Common issues:
- Python dependencies failed to install → Check internet connection
- Models failed to train → Check data generation logs
- Port conflict → Change ports in docker-compose.yml

### Rebuild from Scratch

```bash
# Remove all containers, volumes, images
docker-compose down -v
docker system prune -a

# Rebuild
docker-compose up --build
```

### Access Container Shell

```bash
# API container
docker-compose exec api bash

# Dashboard container
docker-compose exec dashboard sh
```

---

## Custom Configuration

### Environment Variables

Create `.env` file:
```env
API_HOST=0.0.0.0
API_PORT=8000
LOG_LEVEL=INFO
```

### Update docker-compose.yml:
```yaml
services:
  api:
    env_file:
      - .env
```

---

## Production Deployment

For production, consider:

1. **Use specific image tags** (not `latest`)
2. **Add health checks**:
```yaml
services:
  api:
    healthcheck:
      test: ["CMD", "curl", "-f", "http://localhost:8000/health"]
      interval: 30s
      timeout: 10s
      retries: 3
```

3. **Resource limits**:
```yaml
services:
  api:
    deploy:
      resources:
        limits:
          cpus: '2'
          memory: 2G
```

4. **Use secrets** for sensitive data
5. **Enable TLS/HTTPS**
6. **Add authentication**

---

## Testing Docker Setup

After starting containers:

```bash
# Test API health
curl http://localhost:8000/health

# Test detection
curl -X POST http://localhost:8000/detect \
  -H "Content-Type: application/json" \
  -d '{
    "timestamp": "2024-01-15T14:30:00",
    "event_type": "process_creation",
    "process_name": "powershell.exe",
    "parent_process": "winword.exe",
    "command_line": "powershell.exe -enc test",
    "user": "alice",
    "src_ip": "10.0.1.100",
    "dst_ip": "192.168.1.50",
    "dst_port": 4444,
    "bytes_sent": 5000,
    "bytes_recv": 2000
  }'

# Check stats
curl http://localhost:8000/stats
```

---

## Performance

### Container Resource Usage
- **API Container**: ~500MB RAM
- **Dashboard Container**: ~100MB RAM
- **Total Disk**: ~2GB (with models and data)

### Build Time
- **First build**: 2-3 minutes (downloads images, installs deps)
- **Subsequent builds**: 10-30 seconds (uses cache)

### Runtime Performance
- **Cold start**: 2-3 seconds (model loading)
- **Prediction latency**: 10-50ms
- **Throughput**: 100-500 req/sec

---

## Next Steps

1. ✅ Start containers: `docker-compose up --build`
2. ✅ Access dashboard: http://localhost:3000
3. ✅ Test API: `curl http://localhost:8000/health`
4. ✅ View docs: http://localhost:8000/docs
5. ✅ Check logs: `docker-compose logs -f`

---

## Support

If you encounter issues:
- Check logs: `docker-compose logs -f api`
- Verify ports: `docker-compose ps`
- Rebuild: `docker-compose up --build`
- Review documentation in `README.md`

Happy threat hunting! 🔍
