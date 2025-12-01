#!/usr/bin/env python3
"""
Test legitimate websites to see if they're being incorrectly flagged as phishing
"""
import requests
import json

def test_legitimate_sites():
    print("🧪 TESTING LEGITIMATE WEBSITES")
    print("=" * 50)
    
    legitimate_urls = [
        "https://google.com",
        "https://github.com",
        "https://stackoverflow.com", 
        "https://microsoft.com",
        "https://amazon.com",
        "https://youtube.com",
        "https://wikipedia.org",
        "https://linkedin.com",
        "http://110.172.151.102/LMS/index.html",  # Your specific LMS
        "https://example.com",
        "https://localhost:3000",
        "http://localhost:8080"
    ]
    
    false_positives = []
    
    for url in legitimate_urls:
        try:
            response = requests.post("http://localhost:5000/predict", 
                                   json={"url": url}, 
                                   timeout=30)
            
            if response.status_code == 200:
                result = response.json()
                prediction = result.get('result', 'unknown')
                confidence = result.get('confidence', 0)
                
                if prediction == 'phishing':
                    false_positives.append(url)
                    print(f"❌ FALSE POSITIVE: {url}")
                    print(f"   Result: {prediction} (confidence: {confidence:.2%})")
                else:
                    print(f"✅ CORRECT: {url} → {prediction}")
                    
            else:
                print(f"⚠️  HTTP ERROR {response.status_code}: {url}")
                
        except Exception as e:
            print(f"❌ ERROR testing {url}: {e}")
    
    print(f"\n📊 SUMMARY:")
    print(f"False positives: {len(false_positives)}/{len(legitimate_urls)}")
    
    if false_positives:
        print(f"\n🚨 URLs incorrectly flagged as phishing:")
        for url in false_positives:
            print(f"   - {url}")
            
        return false_positives
    else:
        print(f"✅ All legitimate sites correctly identified!")
        return []

if __name__ == "__main__":
    test_legitimate_sites()