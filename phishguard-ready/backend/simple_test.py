#!/usr/bin/env python3

import sys
import joblib
from urllib.parse import urlparse
from my_features import extract_features_from_url

def simple_test():
    print("🧪 Simple Phishing Detection Test")
    print("=" * 50)
    
    # Load the trained model
    try:
        model = joblib.load("phishing_model.pkl")
        print("✅ Model loaded successfully")
    except Exception as e:
        print(f"❌ Error loading model: {e}")
        return
    
    # Test cases - known phishing URLs that should be detected
    phishing_test_cases = [
        "http://google-security-alert.tk/verify",
        "https://paypal-verification.cf/login", 
        "http://amazon-security-update.ml/account",
        "https://microsoft-account-suspended.ga/verify",
        "http://apple-id-locked.top/unlock",
        "https://secure-login-facebook.click/auth"
    ]
    
    # Test cases - legitimate URLs that should be safe
    legitimate_test_cases = [
        "https://www.google.com",
        "https://github.com", 
        "https://www.paypal.com",
        "https://www.microsoft.com",
        "https://www.amazon.com"
    ]
    
    print("\n🚨 Testing Known Phishing URLs (should detect as PHISHING):")
    false_negatives = 0
    for url in phishing_test_cases:
        try:
            features = extract_features_from_url(url)
            prediction = model.predict([features])[0]
            probabilities = model.predict_proba([features])[0]
            
            if prediction == 0:  # 0 = phishing
                print(f"✅ {url} -> PHISHING (correct)")
            else:
                print(f"❌ {url} -> SAFE (FALSE NEGATIVE!)")
                false_negatives += 1
            
            print(f"   Probabilities: Phishing={probabilities[0]:.3f}, Safe={probabilities[1]:.3f}")
            
        except Exception as e:
            print(f"❌ Error processing {url}: {e}")
    
    print(f"\n🔍 Testing Legitimate URLs (should detect as SAFE):")
    false_positives = 0
    for url in legitimate_test_cases:
        try:
            features = extract_features_from_url(url)
            prediction = model.predict([features])[0]
            probabilities = model.predict_proba([features])[0]
            
            if prediction == 1:  # 1 = safe
                print(f"✅ {url} -> SAFE (correct)")
            else:
                print(f"❌ {url} -> PHISHING (FALSE POSITIVE!)")
                false_positives += 1
            
            print(f"   Probabilities: Phishing={probabilities[0]:.3f}, Safe={probabilities[1]:.3f}")
            
        except Exception as e:
            print(f"❌ Error processing {url}: {e}")
    
    print(f"\n📊 Results:")
    print(f"False Negatives (missed phishing): {false_negatives}/{len(phishing_test_cases)}")
    print(f"False Positives (legitimate flagged): {false_positives}/{len(legitimate_test_cases)}")
    
    if false_negatives > 0:
        print("⚠️  WARNING: False negatives detected! The model is missing some phishing URLs.")
    if false_positives > 0:
        print("⚠️  WARNING: False positives detected! The model is flagging legitimate URLs.")

if __name__ == "__main__":
    simple_test()