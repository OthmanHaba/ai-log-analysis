"""
FastAPI server for threat detection
"""
from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import List, Optional, Dict, Any
import sys
sys.path.append('.')

try:
    from src.models.enhanced_predict import EnhancedThreatDetector as ThreatDetector
except:
    from src.models.predict import ThreatDetector
from prometheus_client import Counter, Histogram, Gauge, generate_latest
from fastapi.responses import Response
import time
import json
import asyncio
from datetime import datetime

# Prometheus metrics
prediction_counter = Counter('predictions_total', 'Total predictions')
threat_counter = Counter('threats_detected', 'Threats detected')
prediction_latency = Histogram('prediction_latency_seconds', 'Prediction latency')
active_connections = Gauge('active_websocket_connections', 'Active WebSocket connections')

# Initialize app
app = FastAPI(
    title="Threat Detection AI API",
    description="Production ML-powered threat detection system",
    version="1.0.0"
)

# CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Global detector instance
detector = None

# WebSocket connection manager
class ConnectionManager:
    def __init__(self):
        self.active_connections: List[WebSocket] = []

    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        self.active_connections.append(websocket)
        active_connections.set(len(self.active_connections))

    def disconnect(self, websocket: WebSocket):
        self.active_connections.remove(websocket)
        active_connections.set(len(self.active_connections))

    async def broadcast(self, message: dict):
        for connection in self.active_connections:
            try:
                await connection.send_json(message)
            except:
                pass

manager = ConnectionManager()

# Pydantic models
class SecurityEvent(BaseModel):
    timestamp: str
    event_type: str
    process_name: str
    parent_process: str
    command_line: str
    user: str
    src_ip: str
    dst_ip: str
    dst_port: int
    bytes_sent: int
    bytes_recv: int

class PredictionResponse(BaseModel):
    is_threat: bool
    threat_probability: float
    anomaly_score: Optional[float] = None  # Legacy field
    threat_score: float
    severity: str
    top_features: List[Dict[str, Any]]
    explanation: str
    recommended_action: str
    predicted_technique: Optional[str] = None  # NEW: MITRE ATT&CK technique
    model_contributions: Optional[Dict[str, float]] = None  # NEW: Individual model scores

class BatchPredictionRequest(BaseModel):
    events: List[SecurityEvent]

class HealthResponse(BaseModel):
    status: str
    model_loaded: bool
    timestamp: str

# Startup event
@app.on_event("startup")
async def startup_event():
    global detector
    print("Loading threat detection models...")
    detector = ThreatDetector(model_dir='models')
    print("API ready!")

# Health check
@app.get("/health", response_model=HealthResponse)
async def health():
    """Health check endpoint"""
    return {
        "status": "healthy" if detector is not None else "unhealthy",
        "model_loaded": detector is not None,
        "timestamp": datetime.now().isoformat()
    }

# Metrics endpoint
@app.get("/metrics")
async def metrics():
    """Prometheus metrics endpoint"""
    return Response(content=generate_latest(), media_type="text/plain")

# Single event detection
@app.post("/detect", response_model=PredictionResponse)
async def detect_threat(event: SecurityEvent):
    """Detect threats in a single security event"""
    if detector is None:
        raise HTTPException(status_code=503, detail="Model not loaded")

    start_time = time.time()

    try:
        # Convert to dict
        event_dict = event.dict()

        # Predict
        result = detector.predict(event_dict)

        # Update metrics
        prediction_counter.inc()
        if result['is_threat']:
            threat_counter.inc()
        prediction_latency.observe(time.time() - start_time)

        # Broadcast to WebSocket clients
        await manager.broadcast({
            "type": "new_alert",
            "data": {
                "event": event_dict,
                "prediction": result,
                "timestamp": datetime.now().isoformat()
            }
        })

        return result

    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

# Batch detection
@app.post("/batch_detect")
async def batch_detect(request: BatchPredictionRequest):
    """Detect threats in multiple events"""
    if detector is None:
        raise HTTPException(status_code=503, detail="Model not loaded")

    try:
        # Convert to DataFrame
        import pandas as pd
        events_df = pd.DataFrame([e.dict() for e in request.events])

        # Predict
        results = detector.predict_batch(events_df)

        # Update metrics
        prediction_counter.inc(len(results))
        threats = sum(1 for r in results if r['is_threat'])
        threat_counter.inc(threats)

        return {
            "predictions": results,
            "total": len(results),
            "threats_detected": threats
        }

    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

# WebSocket for real-time alerts
@app.websocket("/ws/alerts")
async def websocket_alerts(websocket: WebSocket):
    """WebSocket endpoint for real-time alert streaming"""
    await manager.connect(websocket)
    try:
        while True:
            # Keep connection alive
            await asyncio.sleep(1)
    except WebSocketDisconnect:
        manager.disconnect(websocket)

# Model info
@app.get("/model/info")
async def model_info():
    """Get model information"""
    if detector is None:
        raise HTTPException(status_code=503, detail="Model not loaded")

    try:
        # Try enhanced detector first
        return detector.get_model_info()
    except:
        # Fallback to legacy info
        return {
            "model_type": "legacy",
            "feature_count": len(detector.feature_pipeline.feature_names),
            "features": detector.feature_pipeline.feature_names,
            "models": {
                "isolation_forest": {
                    "type": "IsolationForest",
                    "n_estimators": detector.isolation_forest.n_estimators
                },
                "xgboost": {
                    "type": "XGBClassifier",
                    "n_estimators": detector.xgb_model.n_estimators,
                    "max_depth": detector.xgb_model.max_depth
                }
            }
        }

# Stats endpoint
@app.get("/stats")
async def get_stats():
    """Get current statistics"""
    return {
        "total_predictions": prediction_counter._value.get(),
        "total_threats": threat_counter._value.get(),
        "active_connections": len(manager.active_connections),
        "timestamp": datetime.now().isoformat()
    }

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
