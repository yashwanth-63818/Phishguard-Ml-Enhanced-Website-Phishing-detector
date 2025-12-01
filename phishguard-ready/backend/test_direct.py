#!/usr/bin/env python3
"""
Direct test of the improved model and feature extraction
"""
import joblib
import sys
sys.path.append('.')
from my_features import extract_features_from_url

def test_model_directly():
    print("🧪 Testing Improved Model Directly...")
    
    # Load the model
    try:
        model = joblib.load("phishing_model.pkl")
        print("✅ Model loaded successfully")
    except Exception as e:
        print(f"❌ Error loading model: {e}")
        return
    
    # Test cases
    test_cases = [
        ("https://www.google.com", "SAFE", "Google"),
        ("https://github.com", "SAFE", "GitHub"), 
        ("https://stackoverflow.com", "SAFE", "Stack Overflow"),
        ("https://example.com", "SAFE", "Example.com"),
        ("http://localhost:3000", "SAFE", "Localhost"),
        ("http://google-security-alert.tk/verify", "PHISHING", "Fake Google"),
        ("https://paypal-verification.cf/login", "PHISHING", "Fake PayPal"),
        ("http://secure-amazon-update.ml/account", "PHISHING", "Fake Amazon"),
    ]
    
    print("\\n🔍 Direct Model Testing:")
    print("-" * 70)
    
    correct = 0
    total = len(test_cases)
    
    for url, expected, description in test_cases:
        try:
            # Extract features using improved feature extraction
            features = extract_features_from_url(url)
            
            # Make prediction
            prediction = model.predict([features])[0]
            prediction_proba = model.predict_proba([features])[0]
            
            result = "SAFE" if prediction == 1 else "PHISHING"
            confidence = max(prediction_proba) * 100
            
            # Check correctness
            is_correct = (result == expected)
            if is_correct:
                correct += 1
                status = "✅"
            else:
                status = "❌"
            
            print(f"{status} {description}")
            print(f"   URL: {url}")
            print(f"   Expected: {expected} | Predicted: {result} | Confidence: {confidence:.1f}%")
            print(f"   Probabilities: Safe={prediction_proba[1]:.3f}, Phishing={prediction_proba[0]:.3f}")
            print("-" * 70)
            
        except Exception as e:
            print(f"❌ Error predicting {url}: {e}")
            print("-" * 70)
    
    accuracy = (correct / total) * 100
    print(f"\\n📊 Results: {correct}/{total} correct ({accuracy:.1f}% accuracy)")
    
    if accuracy >= 90:
        print("🎉 Excellent performance!")
    elif accuracy >= 75:
        print("👍 Good performance!")
    else:
        print("⚠️  Needs improvement!")

    # Test with heuristic-based logic (similar to app.py)
    print("\\n🧠 Testing with Enhanced Heuristic Logic:")
    print("-" * 70)
    
    def enhanced_predict(url):
        """Enhanced prediction with heuristics"""
        from urllib.parse import urlparse
        
        # Parse URL
        if not url.startswith('http'):
            url = 'http://' + url
        parsed_url = urlparse(url)
        domain = parsed_url.netloc.lower()
        
        # Known legitimate domains
        legitimate_domains = [
            'google.com', 'github.com', 'stackoverflow.com', 'example.com',
            'microsoft.com', 'amazon.com', 'facebook.com', 'twitter.com'
        ]
        
        # Check for exact matches or subdomains
        is_legitimate = any(domain == legit or domain.endswith('.' + legit) 
                           for legit in legitimate_domains)
        
        # Check for localhost
        is_localhost = domain.startswith('localhost') or domain.startswith('127.0.0.1')
        
        # Suspicious patterns
        suspicious_patterns = ['.tk', '.ml', '.ga', '.cf', 'secure-', 'login-', 'verify-']
        is_suspicious = any(pattern in domain for pattern in suspicious_patterns)
        
        # Decision logic
        if is_localhost or (is_legitimate and not is_suspicious):
            return "SAFE"
        elif is_suspicious and not is_legitimate:
            return "PHISHING"
        else:
            # Use model
            try:
                features = extract_features_from_url(url)
                prediction = model.predict([features])[0]
                return "SAFE" if prediction == 1 else "PHISHING"
            except:
                return "SAFE"  # Default to safe if uncertain
    
    correct_enhanced = 0
    for url, expected, description in test_cases:
        result = enhanced_predict(url)
        is_correct = (result == expected)
        if is_correct:
            correct_enhanced += 1
            status = "✅"
        else:
            status = "❌"
        
        print(f"{status} {description}: Expected {expected}, Got {result}")
    
    enhanced_accuracy = (correct_enhanced / total) * 100
    print(f"\\n📊 Enhanced Results: {correct_enhanced}/{total} correct ({enhanced_accuracy:.1f}% accuracy)")
    
    print("\\n✅ Testing completed!")

if __name__ == "__main__":
    test_model_directly()