#!/usr/bin/env python3
"""
Test URLs after threshold adjustment
"""
import requests
import time

def test_after_threshold_fix():
    print("🔧 TESTING AFTER THRESHOLD ADJUSTMENT")
    print("=" * 50)
    
    # Test a mix of legitimate sites and some borderline cases
    test_urls = [
        "https://google.com",
        "https://facebook.com", 
        "https://amazon.com",
        "https://paypal.com",
        "https://github.com",
        "https://stackoverflow.com",
        "https://wikipedia.org",
        "https://microsoft.com",
        "https://apple.com",
        "http://110.172.151.102/LMS/index.html",
        "https://example.com",
        "http://localhost:3000",
        "https://test-site.example.org",
        "https://subdomain.github.io",
        "https://docs.python.org"
    ]
    
    print("Waiting for server to restart after code changes...")
    time.sleep(3)
    
    false_positives = []
    
    for url in test_urls:
        try:
            response = requests.post("http://localhost:5000/predict", 
                                   json={"url": url}, 
                                   timeout=15)
            
            if response.status_code == 200:
                result = response.json()
                prediction = result.get('result', 'unknown')
                confidence = result.get('confidence', 0)
                
                if prediction == 'phishing':
                    false_positives.append((url, confidence))
                    print(f"❌ PHISHING: {url} (confidence: {confidence:.1%})")
                else:
                    print(f"✅ SAFE: {url} (confidence: {confidence:.1%})")
                    
            else:
                print(f"⚠️  HTTP {response.status_code}: {url}")
                
        except Exception as e:
            print(f"❌ ERROR {url}: {e}")
    
    print(f"\n📊 RESULTS:")
    print(f"False positives: {len(false_positives)}/{len(test_urls)}")
    
    if false_positives:
        print(f"\n🚨 Still flagged as phishing:")
        for url, conf in false_positives:
            print(f"   - {url} ({conf:.1%} confidence)")
    else:
        print(f"✅ All legitimate sites correctly identified!")

if __name__ == "__main__":
    test_after_threshold_fix()