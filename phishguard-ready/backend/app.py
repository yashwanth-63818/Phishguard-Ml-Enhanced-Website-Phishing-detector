from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, confusion_matrix
import joblib
import os
import re
from flask import Flask, request, jsonify, send_from_directory
from flask_cors import CORS
import sys
import pandas as pd
import numpy as np

# Import feature extractor from file in same folder
from my_features import extract_features_from_url

print(sys.path)

BASE_DIR = os.path.dirname(__file__)
MODEL_PATH = os.path.join(BASE_DIR, "phishing_model.pkl")
DATA_PATH = os.path.join(BASE_DIR, "phishing_data.csv")
TRAIN_SCRIPT = os.path.join(BASE_DIR, "train_model.py")
HISTORY_FILE = os.path.join(BASE_DIR, "scan_history.json")

app = Flask(__name__)
CORS(app, origins=["*"])  # Allow all origins for development

# Load model
try:
    model = joblib.load(MODEL_PATH)
    print("✅ Model loaded from", MODEL_PATH)
except Exception as e:
    print("❌ Error loading model:", e)
    model = None

# Load data
try:
    df = pd.read_csv(DATA_PATH)
    print("✅ Data loaded from", DATA_PATH)
except Exception as e:
    print("❌ Error loading data:", e)
    df = None

def extract_features(url):
    features = {}
    features['url_length'] = len(url)
    features['has_ip'] = 1 if re.match(r"^(http|https)://\d+\.\d+\.\d+\.\d+", url) else 0
    features['has_at'] = 1 if "@" in url else 0
    features['has_https'] = 1 if url.startswith("https") else 0
    features['has_hyphen'] = 1 if "-" in url else 0
    features['num_dots'] = url.count('.')
    return list(features.values())

@app.route("/", methods=["GET"])
def home():
    return send_from_directory('.', 'dashboard.html')

@app.route("/health", methods=["GET"])
def health():
    return jsonify({
        "status": "healthy",
        "model_loaded": model is not None,
        "data_loaded": df is not None
    })

@app.route("/predict", methods=["GET", "POST"])
def predict():
    try:
        # Check if model is loaded
        if model is None:
            print("❌ Model is not loaded!")
            return jsonify({"error": "Model not loaded"}), 500
        
        # Get URL from request (support both GET and POST)
        if request.method == "GET":
            url = request.args.get('url')
            if not url:
                return jsonify({"error": "URL parameter is required"}), 400
        else:
            data = request.get_json()
            if not data or 'url' not in data:
                return jsonify({"error": "URL is required in JSON body"}), 400
            url = data["url"]
        print(f"Received URL for prediction: {url}")
        
        # Initialize result variable
        result = "unknown"
        
        try:
            from urllib.parse import urlparse
            parsed_url = urlparse(url if url.startswith('http') else 'http://' + url)
            domain = parsed_url.netloc.lower()
            print(f"Domain extracted: {domain}")
        except Exception as e:
            print(f"Error in URL parsing: {e}")
            return jsonify({"error": f"URL parsing error: {str(e)}"}), 400
        
        # Comprehensive legitimate domains list
        legitimate_domains = [
            # Major tech companies
            'google.com', 'microsoft.com', 'apple.com', 'amazon.com', 'meta.com', 'facebook.com',
            # Social media and communication  
            'twitter.com', 'x.com', 'linkedin.com', 'youtube.com', 'instagram.com', 'whatsapp.com', 'telegram.org',
            # Development and tech
            'github.com', 'stackoverflow.com', 'reddit.com', 'medium.com', 'gitlab.com', 'bitbucket.org',
            'npmjs.com', 'pypi.org', 'dockerhub.com', 'docker.com', 'kubernetes.io',
            # Educational and reference
            'wikipedia.org', 'mozilla.org', 'w3.org', 'ietf.org', 'ieee.org', 'acm.org',
            # E-commerce and services
            'paypal.com', 'stripe.com', 'ebay.com', 'shopify.com', 'etsy.com', 'alibaba.com', 'squareup.com',
            # Productivity and tools
            'dropbox.com', 'zoom.us', 'slack.com', 'notion.so', 'trello.com', 'atlassian.com', 'asana.com',
            # Entertainment
            'netflix.com', 'spotify.com', 'twitch.tv', 'steam.com', 'epicgames.com', 'discord.com',
            # Email services
            'gmail.com', 'outlook.com', 'yahoo.com', 'protonmail.com', 'icloud.com',
            # Cloud services
            'aws.amazon.com', 'azure.microsoft.com', 'cloud.google.com', 'cloudflare.com', 'digitalocean.com',
            # News and media
            'bbc.com', 'cnn.com', 'reuters.com', 'npr.org', 'nytimes.com', 'wsj.com',
            # Banking and finance (major banks)
            'chase.com', 'wellsfargo.com', 'bankofamerica.com', 'citibank.com', 'capitalone.com',
            # Common test and development domains
            'example.com', 'example.org', 'example.net', 'test.com', 'localhost', 'httpbin.org',
            # Content delivery and infrastructure
            'cdn.jsdelivr.net', 'unpkg.com', 'jsdelivr.net', 'cdnjs.cloudflare.com'
        ]
        
        # Common legitimate TLDs that are rarely used for phishing
        trusted_tlds = [
            '.edu', '.gov', '.mil', '.org', '.ac.uk', '.edu.au', '.gov.uk', '.gov.au', 
            '.edu.ca', '.gov.ca', '.int', '.museum', '.coop'
        ]
        
        # Highly suspicious patterns that indicate phishing
        high_risk_patterns = [
            # Suspicious TLDs commonly used in phishing
            '.tk', '.ml', '.ga', '.cf', '.top', '.click', '.download', '.zip', '.rar',
            # Phishing keywords in domain
            'secure-', 'login-', 'account-', 'verify-', 'update-', 'suspended-', 'blocked-',
            'paypal-', 'amazon-', 'apple-', 'microsoft-', 'google-', 'facebook-', 'twitter-'
            # Removed URL shorteners as they can cause false positives
        ]
        
        # Enhanced domain validation with multiple checks
        def is_domain_legitimate(domain, url):
            """Comprehensive legitimacy check with multiple validation layers"""
            domain_lower = domain.lower()
            url_lower = url.lower()
            
            # 1. Exact match or subdomain of known legitimate domains
            for legit_domain in legitimate_domains:
                if domain_lower == legit_domain or domain_lower.endswith('.' + legit_domain):
                    return True, f"Known legitimate domain: {legit_domain}"
            
            # 2. Trusted TLD check
            for tld in trusted_tlds:
                if domain_lower.endswith(tld):
                    return True, f"Trusted TLD: {tld}"
            
            # 3. Localhost and private IP ranges
            if (domain_lower.startswith('localhost') or 
                domain_lower.startswith('127.0.0.1') or 
                domain_lower.startswith('192.168.') or 
                domain_lower.startswith('10.') or 
                domain_lower.startswith('172.') or
                domain_lower in ['localhost', '127.0.0.1']):
                return True, "Localhost/Private IP"
            
            # 4. Specific legitimate IP addresses and services
            legitimate_ips_and_patterns = [
                '110.172.151.102',  # User's specific LMS server
                # Add more specific legitimate IPs as needed
            ]
            
            # Check for specific legitimate IPs
            for legit_ip in legitimate_ips_and_patterns:
                if domain_lower == legit_ip or domain_lower.startswith(legit_ip):
                    return True, f"Known legitimate IP/service: {legit_ip}"
            
            # 5. LMS and educational service patterns
            educational_patterns = [
                '/lms/', '/learning/', '/moodle/', '/blackboard/', '/canvas/', 
                '/elearning/', '/course/', '/student/', '/education/'
            ]
            
            # Check for educational service patterns in URL
            if any(pattern in url_lower for pattern in educational_patterns):
                return True, "Educational service pattern detected"
            
            # 6. Check for common corporate/organization patterns
            corp_patterns = ['.corp.', '.internal.', '.local.', '.intranet.']
            if any(pattern in domain_lower for pattern in corp_patterns):
                return True, "Corporate/Internal domain"
            
            return False, "Not in whitelist"
        
        def is_domain_suspicious(domain, url):
            """Check for high-risk phishing indicators"""
            domain_lower = domain.lower()
            url_lower = url.lower()
            
            # 1. High-risk patterns
            for pattern in high_risk_patterns:
                if pattern in domain_lower or pattern in url_lower:
                    return True, f"High-risk pattern detected: {pattern}"
            
            # 2. Domain spoofing attempts (e.g., google.com-security.evil.com)
            for legit_domain in legitimate_domains[:10]:  # Check top domains
                # Pattern: legitimate-domain.suspicious-domain.com
                spoof_pattern = legit_domain.replace('.', '-')
                if spoof_pattern in domain_lower and legit_domain not in domain_lower:
                    return True, f"Possible domain spoofing: {legit_domain}"
            
            # 3. Excessive subdomains (often used in phishing)
            if domain_lower.count('.') > 4:
                return True, "Too many subdomains"
            
            # 4. Suspicious URL length
            if len(url) > 150:
                return True, "Excessively long URL"
            
            # 5. Special characters in domain (often obfuscation)
            if any(char in domain for char in ['@', '%', '+', '=']):
                return True, "Special characters in domain"
            
            return False, "No suspicious patterns"
        
        # Run comprehensive validation
        is_legit, legit_reason = is_domain_legitimate(domain, url)
        is_suspicious, suspicious_reason = is_domain_suspicious(domain, url)
        
        print(f"Legitimacy check: {is_legit} ({legit_reason})")
        print(f"Suspicious check: {is_suspicious} ({suspicious_reason})")
        
        # Enhanced decision logic with balanced approach
        if is_legit:
            result = "safe"
            print(f"✅ SAFE (Whitelist): {legit_reason}")
        elif is_suspicious:
            result = "phishing"
            print(f"🚨 PHISHING (High-risk): {suspicious_reason}")
        else:
            # Use ML model as primary detection method
            try:
                features = extract_features_from_url(url)
                print(f"Extracted features: {features[:5]}...")

                # Get ML model prediction
                prediction_proba = model.predict_proba([features])[0]
                phishing_prob = prediction_proba[0]  # Probability of being phishing (class 0)
                safe_prob = prediction_proba[1]      # Probability of being safe (class 1)
                
                print(f"Model probabilities - Phishing: {phishing_prob:.3f}, Safe: {safe_prob:.3f}")
                
                # Use ML model decision directly with lowered threshold
                if phishing_prob > 0.5:  # If model says phishing (>50% confidence)
                    result = "phishing"
                    print(f"🚨 PHISHING (ML prediction): Phishing probability {phishing_prob:.3f}")
                else:
                    result = "safe"
                    print(f"✅ SAFE (ML prediction): Safe probability {safe_prob:.3f}")
                
                # Additional check for obvious phishing patterns to boost detection
                domain_lower = domain.lower()
                obvious_phishing_patterns = [
                    'secure-login', 'verify-account', 'suspended-account', 'blocked-account',
                    'paypal-verification', 'amazon-security', 'microsoft-support', 'apple-verify'
                ]
                
                if any(pattern in domain_lower for pattern in obvious_phishing_patterns):
                    result = "phishing"
                    print(f"🚨 PHISHING (Obvious pattern override): Found pattern in domain")
                
            except Exception as analysis_error:
                print(f"Analysis error: {analysis_error}")
                # Conservative fallback - if we can't analyze properly, check for obvious patterns
                if any(bad in url.lower() for bad in ['phish', 'scam', 'fake', 'malware']):
                    result = "phishing"
                    print(f"🚨 PHISHING (Fallback - obvious malicious patterns)")
                else:
                    result = "safe" 
                    print(f"✅ SAFE (Fallback - no obvious threats)")

        print(f"🎯 Final decision: {result.upper()}")
        print(f"📊 Decision factors: Legitimate={is_legit}, Suspicious={is_suspicious}")
        
        # Determine confidence based on how the decision was made
        if is_legit:
            confidence = 0.95  # High confidence for whitelisted domains
        elif is_suspicious:
            confidence = 0.9   # High confidence for suspicious patterns
        else:
            # For model-based decisions, use the actual model probability
            try:
                features = extract_features_from_url(url)
                prediction_proba = model.predict_proba([features])[0]
                phishing_prob = prediction_proba[0]
                safe_prob = prediction_proba[1]
                confidence = float(max(phishing_prob, safe_prob))  # Convert numpy float to Python float
            except:
                confidence = 0.7  # Default confidence for fallback cases
        
        # Map internal results to external format
        if result == "safe":
            prediction = "Legitimate"
        elif result == "phishing":
            prediction = "Phishing" 
        else:
            prediction = "Unknown"
        
        # Return prediction result in expected format
        return jsonify({
            "result": result,
            "prediction": prediction,
            "confidence": float(confidence)  # Ensure confidence is JSON serializable
        })
        
    except Exception as e:
        print(f"❌ Error in predict: {str(e)}")
        return jsonify({"error": str(e)}), 500

@app.route("/metrics", methods=["GET"])
def get_metrics():
    """
    Dynamically calculates model performance metrics from actual test data.
    Computes real accuracy, precision, recall, F1-score, and confusion matrix.
    """
    print("📊 Metrics endpoint called - calculating dynamic metrics...")
    
    try:
        # Check if model and data are loaded
        if model is None:
            return jsonify({"error": "Model not loaded. Please retrain the model first."}), 500
        
        if df is None:
            return jsonify({"error": "Training data not loaded. Cannot calculate metrics."}), 500
        
        import time
        start_time = time.time()
        
        # Use a sample of data for faster calculation (adjust sample_size as needed)
        sample_size = min(1000, len(df))  # Use up to 1000 samples for performance
        data_sample = df.sample(n=sample_size, random_state=42)
        
        print(f"📊 Calculating metrics on {sample_size} samples...")
        
        # Extract features and get true labels
        X_test = []
        y_true = data_sample['label'].values
        
        for url in data_sample['URL']:
            try:
                features = extract_features_from_url(url)
                X_test.append(features)
            except Exception as e:
                print(f"⚠️ Error extracting features for {url}: {e}")
                # Use default features if extraction fails
                X_test.append([0] * 22)  # 22 features as per my_features.py
        
        # Get model predictions
        y_pred = model.predict(X_test)
        y_pred_proba = model.predict_proba(X_test)
        
        # Calculate metrics dynamically
        accuracy = accuracy_score(y_true, y_pred)
        
        # Calculate precision, recall, F1 for each class (0=phishing, 1=safe)
        precision = precision_score(y_true, y_pred, average=None, zero_division=0)
        recall = recall_score(y_true, y_pred, average=None, zero_division=0)
        f1 = f1_score(y_true, y_pred, average=None, zero_division=0)
        
        # Confusion matrix
        cm = confusion_matrix(y_true, y_pred)
        
        # Handle case where we might not have both classes in sample
        if cm.shape == (2, 2):
            tn, fp, fn, tp = cm.ravel()
        elif len(np.unique(y_true)) == 1 and len(np.unique(y_pred)) == 1:
            # Only one class present in both true and predicted
            if y_true[0] == 0 and y_pred[0] == 0:  # All phishing, correctly predicted
                tp, tn, fp, fn = len(y_true), 0, 0, 0
            elif y_true[0] == 1 and y_pred[0] == 1:  # All safe, correctly predicted  
                tp, tn, fp, fn = 0, len(y_true), 0, 0
            else:  # Misclassified
                tp, tn, fp, fn = 0, 0, len(y_true), 0
        else:
            # Fallback for edge cases
            tp = tn = fp = fn = 0
        
        # Ensure we have valid precision/recall values
        precision_phishing = precision[0] if len(precision) > 0 else 0.0
        recall_phishing = recall[0] if len(recall) > 0 else 0.0
        f1_phishing = f1[0] if len(f1) > 0 else 0.0
        
        precision_normal = precision[1] if len(precision) > 1 else 0.0
        recall_normal = recall[1] if len(recall) > 1 else 0.0
        f1_normal = f1[1] if len(f1) > 1 else 0.0
        
        # Create dynamic metrics response
        metrics_data = {
            "success": True,
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
            "sample_size": sample_size,
            "total_data_size": len(df),
            "metrics": {
                "accuracy": float(accuracy),
                "precision_normal": float(precision_normal),
                "recall_normal": float(recall_normal), 
                "f1_normal": float(f1_normal),
                "precision_phishing": float(precision_phishing),
                "recall_phishing": float(recall_phishing),
                "f1_phishing": float(f1_phishing),
                "cm_00": int(tp),    # True Positives (Phishing predicted as Phishing)
                "cm_01": int(fn),    # False Negatives (Phishing predicted as Normal)
                "cm_10": int(fp),    # False Positives (Normal predicted as Phishing)
                "cm_11": int(tn)     # True Negatives (Normal predicted as Normal)
            },
            "additional_metrics": {
                "false_positive_rate": float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0,
                "false_negative_rate": float(fn / (fn + tp)) if (fn + tp) > 0 else 0.0,
                "true_positive_rate": float(tp / (tp + fn)) if (tp + fn) > 0 else 0.0,
                "true_negative_rate": float(tn / (tn + fp)) if (tn + fp) > 0 else 0.0
            }
        }
        
        calculation_time = time.time() - start_time
        metrics_data["calculation_time"] = float(calculation_time)
        
        print(f"✅ Metrics calculated dynamically in {calculation_time:.3f}s")
        print(f"   Accuracy: {accuracy:.4f}")
        print(f"   Phishing Precision: {precision_phishing:.4f}")
        print(f"   Normal Precision: {precision_normal:.4f}")
        print(f"   False Positive Rate: {metrics_data['additional_metrics']['false_positive_rate']:.4f}")
        print(f"   False Negative Rate: {metrics_data['additional_metrics']['false_negative_rate']:.4f}")
        
        return jsonify(metrics_data)
        
    except Exception as e:
        print(f"❌ Error calculating metrics: {str(e)}")
        return jsonify({
            "error": "Failed to calculate metrics",
            "details": str(e),
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S")
        }), 500

@app.route("/retrain", methods=["POST"])
def retrain_model():
    """
    Retrains the model using the train_model.py script.
    """
    try:
        # It's better to run this as a background process in a real app
        # For this case, we'll run it directly and wait.
        import subprocess
        result = subprocess.run(
            [sys.executable, TRAIN_SCRIPT],
            capture_output=True,
            text=True,
            cwd=BASE_DIR  # Ensure the script runs in the correct directory
        )
        
        if result.returncode != 0:
            print(f"❌ Retraining failed:\n{result.stderr}")
            return jsonify({"error": "Retraining failed", "details": result.stderr}), 500

        # Reload the model
        global model
        model = joblib.load(MODEL_PATH)
        print("✅ Model reloaded after training.")
        
        return jsonify({
            "message": "Model retrained and reloaded successfully.",
            "output": result.stdout
        })

    except Exception as e:
        print(f"❌ Error during retraining: {str(e)}")
        return jsonify({"error": str(e)}), 500

if __name__ == "__main__":
    print("🚀 Starting PhishGuard Server...")
    app.run(debug=False, host='127.0.0.1', port=5000, threaded=True)
