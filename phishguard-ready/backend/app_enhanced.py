"""
PhishGuard Enhanced Web Server

A simplified, robust Flask web server that uses the consolidated PhishGuard Core System.
This provides a clean API interface with improved error handling and monitoring.

Features:
- Clean separation of concerns
- Comprehensive error handling
- Performance monitoring
- RESTful API design
- Built-in dashboard
"""

import os
import sys
import subprocess
from flask import Flask, request, jsonify, send_from_directory
from flask_cors import CORS
from datetime import datetime
import logging
import json

# Import the consolidated PhishGuard Core System
try:
    from phishguard_core import phishguard, predict_url, get_system_status
    print("✅ PhishGuard Core System imported successfully")
except ImportError as e:
    print(f"❌ Failed to import PhishGuard Core System: {e}")
    print("Please ensure phishguard_core.py is in the same directory")
    sys.exit(1)

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('phishguard_server.log'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)

# Initialize Flask app
app = Flask(__name__)
CORS(app, origins=["*"])  # Configure CORS for all origins in development

# Configuration
BASE_DIR = os.path.dirname(__file__)
DASHBOARD_FILE = os.path.join(BASE_DIR, "dashboard.html")
TRAIN_SCRIPT = os.path.join(BASE_DIR, "train_model.py")
HISTORY_FILE = os.path.join(BASE_DIR, "scan_history.json")

class PhishGuardServer:
    """Enhanced PhishGuard web server with comprehensive monitoring and error handling"""
    
    def __init__(self):
        self.start_time = datetime.now()
        self.request_count = 0
        self.error_count = 0
        logger.info("🚀 PhishGuard Enhanced Server initialized")
    
    def log_request(self, endpoint: str, success: bool = True):
        """Log request for monitoring"""
        self.request_count += 1
        if not success:
            self.error_count += 1
        logger.info(f"📊 Request #{self.request_count} to /{endpoint} - {'Success' if success else 'Error'}")

# Initialize server instance
server = PhishGuardServer()

@app.route("/", methods=["GET"])
def home():
    """Serve the dashboard HTML page"""
    try:
        server.log_request("dashboard")
        if os.path.exists(DASHBOARD_FILE):
            return send_from_directory('.', 'dashboard.html')
        else:
            return jsonify({
                "message": "PhishGuard API Server",
                "status": "running",
                "dashboard": "dashboard.html not found",
                "endpoints": {
                    "/health": "System health check",
                    "/predict": "URL prediction (GET/POST)",
                    "/metrics": "Model performance metrics",
                    "/status": "Comprehensive system status",
                    "/retrain": "Retrain model (POST)"
                }
            })
    except Exception as e:
        server.log_request("dashboard", False)
        logger.error(f"❌ Error serving dashboard: {str(e)}")
        return jsonify({"error": "Dashboard unavailable"}), 500

@app.route("/health", methods=["GET"])
def health():
    """Enhanced health check endpoint"""
    try:
        server.log_request("health")
        
        # Get system status from core
        core_status = get_system_status()
        
        uptime_seconds = int((datetime.now() - server.start_time).total_seconds())
        uptime_formatted = f"{uptime_seconds // 3600}h {(uptime_seconds % 3600) // 60}m {uptime_seconds % 60}s"
        
        health_data = {
            "status": "healthy",
            "timestamp": datetime.now().isoformat(),
            "server": {
                "uptime": uptime_formatted,
                "total_requests": server.request_count,
                "error_count": server.error_count,
                "error_rate": (server.error_count / max(1, server.request_count)) * 100
            },
            "phishguard_core": core_status["system_status"],
            "performance": core_status["performance_stats"]
        }
        
        return jsonify(health_data)
        
    except Exception as e:
        server.log_request("health", False)
        logger.error(f"❌ Health check error: {str(e)}")
        return jsonify({"error": "Health check failed", "details": str(e)}), 500

@app.route("/predict", methods=["GET", "POST"])
def predict():
    """Enhanced URL prediction endpoint with comprehensive error handling"""
    try:
        server.log_request("predict")
        
        # Extract URL from request
        if request.method == "GET":
            url = request.args.get('url')
            if not url:
                return jsonify({
                    "error": "Missing 'url' parameter",
                    "usage": "GET /predict?url=<URL_TO_CHECK>"
                }), 400
        else:  # POST
            data = request.get_json()
            if not data or 'url' not in data:
                return jsonify({
                    "error": "Missing 'url' in JSON body",
                    "usage": "POST /predict with JSON: {'url': '<URL_TO_CHECK>'}"
                }), 400
            url = data["url"]
        
        # Validate URL
        if not url or len(url.strip()) == 0:
            return jsonify({"error": "Empty URL provided"}), 400
        
        if len(url) > 2048:  # Reasonable URL length limit
            return jsonify({"error": "URL too long (max 2048 characters)"}), 400
        
        url = url.strip()
        logger.info(f"🔍 Prediction request for URL: {url}")
        
        # Get prediction from core system
        result = predict_url(url)
        
        if result.get('prediction') == 'error':
            server.log_request("predict", False)
            return jsonify({
                "error": "Prediction failed",
                "details": result.get('reason', 'Unknown error'),
                "url": url
            }), 500
        
        # Format response for API compatibility
        api_response = {
            "url": result["url"],
            "result": result["prediction"],  # 'safe' or 'phishing'
            "prediction": "Legitimate" if result["prediction"] == "safe" else "Phishing",
            "confidence": result["confidence"],
            "method": result["method"],
            "reason": result["reason"],
            "timestamp": result["timestamp"]
        }
        
        # Add model details if available
        if result.get("model_probabilities"):
            api_response["model_details"] = {
                "phishing_probability": result["model_probabilities"]["phishing"],
                "safe_probability": result["model_probabilities"]["safe"]
            }
        
        logger.info(f"✅ Prediction completed: {api_response['prediction']} (confidence: {api_response['confidence']:.3f})")
        
        # Save to history (optional)
        try:
            save_to_history(api_response)
        except Exception as history_error:
            logger.warning(f"⚠️ Failed to save to history: {history_error}")
        
        return jsonify(api_response)
        
    except Exception as e:
        server.log_request("predict", False)
        logger.error(f"❌ Prediction error: {str(e)}")
        return jsonify({
            "error": "Internal prediction error",
            "details": str(e),
            "timestamp": datetime.now().isoformat()
        }), 500

@app.route("/metrics", methods=["GET"])
def metrics():
    """Enhanced metrics endpoint with caching and error handling"""
    try:
        server.log_request("metrics")
        logger.info("📊 Metrics calculation requested")
        
        # Get metrics from core system
        metrics_data = phishguard.get_model_metrics(use_sample=True)
        
        if 'error' in metrics_data:
            return jsonify({
                "error": "Metrics calculation failed",
                "details": metrics_data['error']
            }), 500
        
        # Add server metrics
        metrics_data["server_stats"] = {
            "total_requests": server.request_count,
            "error_count": server.error_count,
            "uptime": int((datetime.now() - server.start_time).total_seconds())
        }
        
        logger.info("✅ Metrics calculated successfully")
        return jsonify(metrics_data)
        
    except Exception as e:
        server.log_request("metrics", False)
        logger.error(f"❌ Metrics error: {str(e)}")
        return jsonify({
            "error": "Metrics calculation failed",
            "details": str(e)
        }), 500

@app.route("/status", methods=["GET"])
def status():
    """Comprehensive system status endpoint"""
    try:
        server.log_request("status")
        
        # Get comprehensive status from core system
        core_status = get_system_status()
        
        # Add server-specific information
        server_status = {
            "server_info": {
                "start_time": server.start_time.isoformat(),
                "uptime_seconds": int((datetime.now() - server.start_time).total_seconds()),
                "total_requests": server.request_count,
                "error_count": server.error_count,
                "success_rate": ((server.request_count - server.error_count) / max(1, server.request_count)) * 100
            },
            "core_system": core_status,
            "api_endpoints": {
                "health": "GET /health - System health check",
                "predict": "GET/POST /predict - URL prediction", 
                "metrics": "GET /metrics - Model performance metrics",
                "status": "GET /status - Comprehensive system status",
                "retrain": "POST /retrain - Retrain the model"
            }
        }
        
        return jsonify(server_status)
        
    except Exception as e:
        server.log_request("status", False)
        logger.error(f"❌ Status error: {str(e)}")
        return jsonify({"error": "Status check failed", "details": str(e)}), 500

@app.route("/retrain", methods=["POST"])
def retrain():
    """Enhanced model retraining endpoint"""
    try:
        server.log_request("retrain")
        logger.info("🔄 Model retraining requested")
        
        if not os.path.exists(TRAIN_SCRIPT):
            return jsonify({
                "error": "Training script not found",
                "path": TRAIN_SCRIPT
            }), 500
        
        # Run training script
        result = subprocess.run(
            [sys.executable, TRAIN_SCRIPT],
            capture_output=True,
            text=True,
            cwd=BASE_DIR,
            timeout=300  # 5 minute timeout
        )
        
        if result.returncode != 0:
            logger.error(f"❌ Training failed: {result.stderr}")
            return jsonify({
                "error": "Model training failed",
                "details": result.stderr,
                "stdout": result.stdout
            }), 500
        
        # Reload the model in core system
        if phishguard.load_model():
            logger.info("✅ Model retrained and reloaded successfully")
            return jsonify({
                "success": True,
                "message": "Model retrained and reloaded successfully",
                "output": result.stdout,
                "timestamp": datetime.now().isoformat()
            })
        else:
            return jsonify({
                "error": "Training succeeded but model reload failed",
                "training_output": result.stdout
            }), 500
            
    except subprocess.TimeoutExpired:
        server.log_request("retrain", False)
        logger.error("❌ Training timeout")
        return jsonify({"error": "Training timeout (>5 minutes)"}), 408
    except Exception as e:
        server.log_request("retrain", False)
        logger.error(f"❌ Retraining error: {str(e)}")
        return jsonify({"error": "Retraining failed", "details": str(e)}), 500

@app.route("/reset-stats", methods=["POST"])
def reset_stats():
    """Reset system statistics"""
    try:
        server.log_request("reset-stats")
        
        # Reset core system stats
        phishguard.reset_stats()
        
        # Reset server stats
        server.request_count = 0
        server.error_count = 0
        server.start_time = datetime.now()
        
        logger.info("📊 All statistics reset")
        return jsonify({
            "success": True,
            "message": "All statistics reset",
            "timestamp": datetime.now().isoformat()
        })
        
    except Exception as e:
        logger.error(f"❌ Reset stats error: {str(e)}")
        return jsonify({"error": "Failed to reset statistics", "details": str(e)}), 500

def save_to_history(prediction_result):
    """Save prediction result to history file"""
    try:
        history_data = []
        
        # Load existing history
        if os.path.exists(HISTORY_FILE):
            with open(HISTORY_FILE, 'r') as f:
                history_data = json.load(f)
        
        # Add new result
        history_data.append(prediction_result)
        
        # Keep only last 1000 entries
        if len(history_data) > 1000:
            history_data = history_data[-1000:]
        
        # Save back
        with open(HISTORY_FILE, 'w') as f:
            json.dump(history_data, f, indent=2)
            
    except Exception as e:
        logger.warning(f"⚠️ Failed to save history: {e}")

@app.errorhandler(404)
def not_found(error):
    """Handle 404 errors"""
    return jsonify({
        "error": "Endpoint not found",
        "available_endpoints": [
            "GET /health", "GET|POST /predict", "GET /metrics", 
            "GET /status", "POST /retrain", "POST /reset-stats"
        ]
    }), 404

@app.errorhandler(405)
def method_not_allowed(error):
    """Handle 405 errors"""
    return jsonify({"error": "Method not allowed for this endpoint"}), 405

@app.errorhandler(500)
def internal_error(error):
    """Handle 500 errors"""
    logger.error(f"❌ Internal server error: {str(error)}")
    return jsonify({"error": "Internal server error"}), 500

if __name__ == "__main__":
    print("🚀 Starting PhishGuard Enhanced Server...")
    print("📊 Endpoints available:")
    print("   GET  /            - Dashboard")
    print("   GET  /health      - Health check")
    print("   GET  /predict     - URL prediction (GET ?url=<URL>)")
    print("   POST /predict     - URL prediction (JSON {\"url\": \"<URL>\"})")
    print("   GET  /metrics     - Model performance metrics")
    print("   GET  /status      - Comprehensive system status")
    print("   POST /retrain     - Retrain the model")
    print("   POST /reset-stats - Reset statistics")
    print("")
    print("🌐 Server will be available at: http://127.0.0.1:5000")
    print("📝 Logs are saved to: phishguard_server.log")
    print("")
    
    try:
        app.run(
            debug=False,  # Disable debug mode for production-like behavior
            host='127.0.0.1',
            port=5000,
            threaded=True  # Enable threading for better performance
        )
    except KeyboardInterrupt:
        print("\n🛑 Server stopped by user")
    except Exception as e:
        print(f"❌ Server startup failed: {str(e)}")
        logger.error(f"Server startup error: {str(e)}")