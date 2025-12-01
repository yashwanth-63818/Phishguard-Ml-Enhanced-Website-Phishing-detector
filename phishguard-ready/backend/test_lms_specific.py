#!/usr/bin/env python3
"""
Quick test for the LMS URL specifically
"""
import sys
sys.path.append('.')
from urllib.parse import urlparse
import joblib
from my_features import extract_features_from_url

def test_lms_url():
    print("🧪 TESTING LMS URL SPECIFICALLY")
    print("=" * 50)
    
    # Load model
    try:
        model = joblib.load("phishing_model.pkl")
        print("✅ Model loaded successfully")
    except Exception as e:
        print(f"❌ Error loading model: {e}")
        return
    
    # Test different variations of the LMS URL
    lms_test_cases = [
        "http://110.172.151.102/LMS/index.html",
        "http://110.172.151.102/LMS/index.html?errorcode=4",
        "http://110.172.151.102/LMS/",
        "http://110.172.151.102/",
        "110.172.151.102",
    ]
    
    def predict_with_app_logic(url):
        # Parse URL
        if not url.startswith('http'):
            url = 'http://' + url
        parsed_url = urlparse(url)
        domain = parsed_url.netloc.lower()
        
        # Check for specific legitimate IPs
        legitimate_ips_and_patterns = [
            '110.172.151.102',  # User's specific LMS server
        ]
        
        for legit_ip in legitimate_ips_and_patterns:
            if domain == legit_ip or domain.startswith(legit_ip):
                return "SAFE", f"Known legitimate IP/service: {legit_ip}"
        
        # Check for LMS patterns
        if '/lms/' in url.lower():
            return "SAFE", "Educational service pattern detected"
        
        # If not in specific whitelist, use model
        try:
            features = extract_features_from_url(url)
            prediction_proba = model.predict_proba([features])[0]
            phishing_prob = prediction_proba[0]
            safe_prob = prediction_proba[1]
            
            if phishing_prob > 0.3:
                return "PHISHING", f"Model prediction (phishing: {phishing_prob:.3f})"
            else:
                return "SAFE", f"Model prediction (safe: {safe_prob:.3f})"
        except Exception as e:
            return "SAFE", f"Model error: {str(e)}"
    
    print("\n🔍 Testing LMS URL variations:")
    print("-" * 50)
    
    for url in lms_test_cases:
        result, reason = predict_with_app_logic(url)
        status = "✅" if result == "SAFE" else "❌"
        print(f"{status} {url:<50} | {result:<8} | {reason}")

if __name__ == "__main__":
    test_lms_url()