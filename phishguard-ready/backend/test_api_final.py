#!/usr/bin/env python3
import requests
import json
import time

def test_api():
    print("🧪 Testing PhishGuard API")
    print("=" * 40)
    
    base_url = "http://127.0.0.1:5000"
    
    # Wait a moment for the server to fully start
    time.sleep(2)
    
    # Test health endpoint
    try:
        response = requests.get(f"{base_url}/health")
        print(f"✅ Health check: {response.json()}")
    except Exception as e:
        print(f"❌ Health check failed: {e}")
        return
    
    # Test cases
    test_cases = [
        # Legitimate URLs (should be SAFE)
        ("https://github.com", "GitHub (legitimate)"),
        ("https://www.google.com", "Google (legitimate)"),
        ("https://www.paypal.com", "PayPal (legitimate)"),
        
        # Phishing URLs (should be PHISHING)  
        ("http://google-security-alert.tk/verify", "Fake Google (phishing)"),
        ("https://paypal-verification.cf/login", "Fake PayPal (phishing)"),
        ("http://amazon-security-update.ml/account", "Fake Amazon (phishing)")
    ]
    
    print(f"\n🔍 Testing Prediction Endpoint:")
    false_positives = 0
    false_negatives = 0
    
    for url, description in test_cases:
        try:
            response = requests.post(
                f"{base_url}/predict",
                json={"url": url},
                headers={"Content-Type": "application/json"}
            )
            
            if response.status_code == 200:
                result = response.json()["result"]
                
                # Check if this is expected to be safe or phishing
                if "legitimate" in description.lower():
                    expected = "safe"
                    if result != "safe":
                        false_positives += 1
                        status = "❌ FALSE POSITIVE"
                    else:
                        status = "✅"
                else:  # phishing
                    expected = "phishing" 
                    if result != "phishing":
                        false_negatives += 1
                        status = "❌ FALSE NEGATIVE"
                    else:
                        status = "✅"
                
                print(f"{status} {description:<30} -> {result.upper()}")
                
            else:
                print(f"❌ API Error for {url}: {response.status_code}")
                
        except Exception as e:
            print(f"❌ Request failed for {url}: {e}")
    
    print(f"\n📊 Results Summary:")
    print(f"False Positives (legitimate flagged as phishing): {false_positives}")
    print(f"False Negatives (phishing flagged as safe): {false_negatives}")
    
    if false_negatives == 0:
        print("🎉 SUCCESS: No false negatives! All phishing URLs detected.")
    else:
        print("⚠️  WARNING: False negatives detected - some phishing URLs missed!")
        
    if false_positives == 0:
        print("🎉 SUCCESS: No false positives! All legitimate URLs correctly identified.")
    else:
        print("⚠️  WARNING: False positives detected - some legitimate URLs flagged!")

if __name__ == "__main__":
    test_api()