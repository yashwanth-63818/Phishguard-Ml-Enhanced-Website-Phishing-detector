#!/usr/bin/env python3
import sys
import joblib
from my_features import extract_features_from_url

def debug_test():
    print("🔍 Debug Test Starting...")
    
    # Test model loading
    try:
        model = joblib.load("phishing_model.pkl")
        print("✅ Model loaded successfully")
    except Exception as e:
        print(f"❌ Error loading model: {e}")
        return
    
    # Test a simple phishing URL
    test_urls = [
        "http://google-security-alert.tk/verify",
        "https://paypal-verification.cf/login", 
        "https://www.google.com",
        "https://github.com"
    ]
    
    for url in test_urls:
        try:
            features = extract_features_from_url(url)
            prediction = model.predict([features])[0]
            proba = model.predict_proba([features])[0]
            
            print(f"URL: {url}")
            print(f"  Prediction: {prediction} (0=phishing, 1=safe)")
            print(f"  Probabilities: Phishing={proba[0]:.3f}, Safe={proba[1]:.3f}")
            print()
            
        except Exception as e:
            print(f"Error processing {url}: {e}")

if __name__ == "__main__":
    debug_test()