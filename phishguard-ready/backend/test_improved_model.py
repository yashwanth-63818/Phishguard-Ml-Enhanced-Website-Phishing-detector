#!/usr/bin/env python3
"""
Comprehensive test script for improved phishing detection
"""
import joblib
from my_features import extract_features_from_url

def test_improved_model():
    print("🧪 Testing Improved Phishing Detection Model...")
    
    # Load the model
    try:
        model = joblib.load("phishing_model.pkl")
        print("✅ Model loaded successfully")
    except Exception as e:
        print(f"❌ Error loading model: {e}")
        return
    
    # Test cases with known expected results
    test_cases = [
        # Legitimate websites (should be SAFE)
        ("https://www.google.com", "SAFE", "Google - Major search engine"),
        ("https://github.com", "SAFE", "GitHub - Code repository"),
        ("https://stackoverflow.com", "SAFE", "Stack Overflow - Developer community"),
        ("https://www.microsoft.com", "SAFE", "Microsoft - Tech company"),
        ("https://www.amazon.com", "SAFE", "Amazon - E-commerce"),
        ("https://mail.google.com", "SAFE", "Gmail - Google email service"),
        ("https://docs.microsoft.com", "SAFE", "Microsoft documentation"),
        
        # Suspicious/Phishing patterns (should be PHISHING)
        ("http://google-security-alert.tk/verify-account", "PHISHING", "Fake Google with suspicious TLD"),
        ("https://paypal-verification-required.cf/login", "PHISHING", "Fake PayPal with suspicious TLD"),
        ("http://secure-amazon-update.ml/account", "PHISHING", "Fake Amazon with suspicious patterns"),
        ("https://microsoft-account-suspended.ga/verify", "PHISHING", "Fake Microsoft suspension"),
        ("http://google.com-security-alert.com/login", "PHISHING", "Domain spoofing Google"),
        ("https://www.paypal.com-secure-login.info/verify", "PHISHING", "PayPal domain spoofing"),
        
        # Edge cases
        ("https://example.com", "SAFE", "Standard test domain"),
        ("http://localhost:3000", "SAFE", "Local development"),
        ("https://subdomain.github.com", "SAFE", "GitHub subdomain"),
    ]
    
    print("\\n🔍 Testing URL predictions:")
    print("-" * 80)
    
    correct_predictions = 0
    total_predictions = len(test_cases)
    
    for url, expected, description in test_cases:
        try:
            # Extract features
            features = extract_features_from_url(url)
            
            # Make prediction
            prediction = model.predict([features])[0]
            prediction_proba = model.predict_proba([features])[0]
            
            result = "SAFE" if prediction == 1 else "PHISHING"
            confidence = max(prediction_proba) * 100
            
            # Check if prediction matches expected result
            is_correct = (result == expected)
            if is_correct:
                correct_predictions += 1
                status = "✅ CORRECT"
            else:
                status = "❌ WRONG"
            
            print(f"{status}")
            print(f"URL: {url}")
            print(f"Description: {description}")
            print(f"Expected: {expected} | Predicted: {result} | Confidence: {confidence:.1f}%")
            print(f"Probabilities: Safe={prediction_proba[1]:.3f}, Phishing={prediction_proba[0]:.3f}")
            print("-" * 80)
            
        except Exception as e:
            print(f"❌ Error predicting {url}: {e}")
            print("-" * 80)
    
    # Calculate accuracy
    accuracy = (correct_predictions / total_predictions) * 100
    print(f"\\n📊 Test Results Summary:")
    print(f"Correct Predictions: {correct_predictions}/{total_predictions}")
    print(f"Test Accuracy: {accuracy:.1f}%")
    
    if accuracy >= 90:
        print("🎉 Excellent! Model performs very well on test cases.")
    elif accuracy >= 80:
        print("👍 Good! Model performs well with minor issues.")
    elif accuracy >= 70:
        print("⚠️  Fair! Model needs some improvement.")
    else:
        print("🚨 Poor! Model needs significant improvement.")
    
    print("\\n✅ Comprehensive test completed!")

if __name__ == "__main__":
    test_improved_model()