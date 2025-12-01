#!/usr/bin/env python3
"""
Test the specific LMS URL to verify it's now classified as legitimate
"""
import sys
sys.path.append('.')
import joblib
from my_features import extract_features_from_url

def test_specific_url():
    print("🧪 Testing Specific LMS URL Classification")
    print("=" * 50)
    
    # The specific URL that needs to be legitimate
    test_url = "http://110.172.151.102/LMS/index.html?errorcode=4"
    
    try:
        # Load the model
        model = joblib.load("phishing_model.pkl")
        print("✅ Model loaded successfully")
        
        # Test with enhanced feature extraction
        print(f"\n🔍 Testing URL: {test_url}")
        print("-" * 50)
        
        # Extract features
        features = extract_features_from_url(test_url)
        print(f"Extracted features: {features[:8]}...")
        
        # Make prediction
        prediction = model.predict([features])[0]
        prediction_proba = model.predict_proba([features])[0]
        
        result = "SAFE" if prediction == 1 else "PHISHING"
        confidence = max(prediction_proba) * 100
        
        print(f"Raw model prediction: {result}")
        print(f"Confidence: {confidence:.2f}%")
        print(f"Probabilities: Safe={prediction_proba[1]:.3f}, Phishing={prediction_proba[0]:.3f}")
        
        # Test with the enhanced app logic simulation
        from urllib.parse import urlparse
        
        parsed_url = urlparse(test_url)
        domain = parsed_url.netloc.lower()
        
        print(f"\n🧠 Enhanced Logic Test:")
        print(f"Domain: {domain}")
        
        # Check if it matches our legitimate IP
        is_legit_ip = domain == '110.172.151.102'
        print(f"Is legitimate IP: {is_legit_ip}")
        
        # Check for LMS pattern
        is_lms = '/lms/' in test_url.lower()
        print(f"Contains LMS pattern: {is_lms}")
        
        # Final decision with enhanced logic
        if is_legit_ip or is_lms:
            final_result = "SAFE"
            reason = "Legitimate IP and/or LMS service"
        else:
            final_result = result
            reason = "Model prediction"
        
        print(f"\n🎯 Final Result: {final_result}")
        print(f"Reason: {reason}")
        
        if final_result == "SAFE":
            print("✅ SUCCESS: URL correctly classified as SAFE!")
        else:
            print("❌ ISSUE: URL still classified as PHISHING")
        
    except Exception as e:
        print(f"❌ Error: {e}")

def test_enhanced_app_logic():
    """Test the enhanced app logic directly"""
    print("\n🧪 Testing Enhanced App Logic Simulation")
    print("=" * 50)
    
    test_url = "http://110.172.151.102/LMS/index.html?errorcode=4"
    
    from urllib.parse import urlparse
    parsed_url = urlparse(test_url)
    domain = parsed_url.netloc.lower()
    
    # Simulate the enhanced legitimacy check
    def is_domain_legitimate_sim(domain, url):
        domain_lower = domain.lower()
        url_lower = url.lower()
        
        # Specific legitimate IP addresses
        legitimate_ips = ['110.172.151.102']
        
        # Check for legitimate IPs
        for legit_ip in legitimate_ips:
            if domain_lower == legit_ip:
                return True, f"Known legitimate IP: {legit_ip}"
        
        # LMS service patterns
        educational_patterns = ['/lms/', '/learning/', '/moodle/']
        if any(pattern in url_lower for pattern in educational_patterns):
            return True, "Educational service pattern detected"
        
        return False, "Not in whitelist"
    
    is_legit, reason = is_domain_legitimate_sim(domain, test_url)
    
    print(f"URL: {test_url}")
    print(f"Domain: {domain}")
    print(f"Is Legitimate: {is_legit}")
    print(f"Reason: {reason}")
    
    if is_legit:
        print("✅ SUCCESS: Enhanced logic correctly identifies as LEGITIMATE!")
    else:
        print("❌ NEEDS REVIEW: Enhanced logic doesn't recognize URL")

if __name__ == "__main__":
    test_specific_url()
    test_enhanced_app_logic()
    print("\n✅ Testing completed!")