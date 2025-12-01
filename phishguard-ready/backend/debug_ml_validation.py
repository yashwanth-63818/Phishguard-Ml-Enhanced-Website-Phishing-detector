#!/usr/bin/env python3
"""
Debug the ML model validation process
"""
import sys
sys.path.append('.')
import requests
import json

def debug_prediction_process(url):
    print(f"🔍 DEBUGGING PREDICTION FOR: {url}")
    print("=" * 60)
    
    try:
        # Make request to the Flask API
        response = requests.post("http://localhost:5000/predict", 
                               json={"url": url}, 
                               timeout=30)
        
        if response.status_code == 200:
            result = response.json()
            print(f"📊 API Response: {json.dumps(result, indent=2)}")
        else:
            print(f"❌ HTTP Error {response.status_code}: {response.text}")
            
    except Exception as e:
        print(f"❌ Request Error: {e}")

def test_ml_model_directly():
    print("\n🤖 TESTING ML MODEL DIRECTLY")
    print("=" * 60)
    
    try:
        import joblib
        from my_features import extract_features_from_url
        
        # Load model
        model = joblib.load("phishing_model.pkl")
        print(f"✅ Model loaded: {type(model).__name__}")
        
        # Test URLs
        test_urls = [
            "https://google.com",                                    # Should be SAFE
            "http://paypal-security-update.suspicious.com/login",   # Should be PHISHING
            "https://github.com",                                   # Should be SAFE
            "http://bank-verify-account.phish.org/secure"          # Should be PHISHING
        ]
        
        for url in test_urls:
            print(f"\n🧪 Testing: {url}")
            
            # Extract features
            features = extract_features_from_url(url)
            print(f"   Features (first 10): {features[:10]}")
            
            # Get model predictions
            prediction = model.predict([features])[0]
            probabilities = model.predict_proba([features])[0]
            
            phishing_prob = probabilities[0]  # Class 0 = Phishing
            safe_prob = probabilities[1]      # Class 1 = Safe
            
            predicted_label = "PHISHING" if prediction == 0 else "SAFE"
            
            print(f"   Model Prediction: {predicted_label}")
            print(f"   Phishing Probability: {phishing_prob:.3f}")
            print(f"   Safe Probability: {safe_prob:.3f}")
            
            # Check what the API would decide with current thresholds
            if phishing_prob > 0.6:
                api_decision = "PHISHING (high confidence)"
            elif safe_prob > 0.6:
                api_decision = "SAFE (high confidence)"
            elif phishing_prob > 0.5:
                api_decision = "PHISHING (majority)"
            else:
                api_decision = "SAFE (majority)"
                
            print(f"   API Decision (with thresholds): {api_decision}")
            
    except Exception as e:
        print(f"❌ Direct ML Test Error: {e}")
        import traceback
        traceback.print_exc()

if __name__ == "__main__":
    # Test some URLs through the API
    test_urls = [
        "https://google.com",
        "http://paypal-security-update.suspicious.com/login",
        "https://github.com",
        "http://bank-verify-account.phish.org/secure"
    ]
    
    for url in test_urls:
        debug_prediction_process(url)
        print()
    
    # Test ML model directly
    test_ml_model_directly()