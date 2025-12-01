#!/usr/bin/env python3
"""
Test script to verify XGBoost model functionality
"""
import joblib
from my_features import extract_features_from_url

def test_xgboost_model():
    print("🧪 Testing XGBoost Model...")
    
    # Load the XGBoost model
    try:
        model = joblib.load("phishing_model_xgboost.pkl")
        print("✅ XGBoost model loaded successfully")
    except Exception as e:
        print(f"❌ Error loading XGBoost model: {e}")
        return
    
    # Test URLs
    test_urls = [
        "https://google.com",  # Should be safe
        "http://suspicious-phishing-site123.tk/login.php",  # Should be phishing
        "https://github.com",  # Should be safe
        "http://fake-bank-site.com/secure/login.html"  # Should be phishing
    ]
    
    print("\n🔍 Testing URL predictions:")
    print("-" * 50)
    
    for url in test_urls:
        try:
            # Extract features
            features = extract_features_from_url(url)
            
            # Make prediction
            prediction = model.predict([features])[0]
            prediction_proba = model.predict_proba([features])[0]
            
            result = "SAFE" if prediction == 1 else "PHISHING"
            confidence = max(prediction_proba) * 100
            
            print(f"URL: {url}")
            print(f"Prediction: {result} (confidence: {confidence:.2f}%)")
            print("-" * 50)
            
        except Exception as e:
            print(f"❌ Error predicting {url}: {e}")
            print("-" * 50)
    
    print("✅ XGBoost model test completed!")

if __name__ == "__main__":
    test_xgboost_model()