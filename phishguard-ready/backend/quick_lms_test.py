#!/usr/bin/env python3
"""
Quick test for the specific LMS URL
"""
import requests
import time

def test_lms_url():
    print("🧪 Testing LMS URL through API")
    print("=" * 40)
    
    url_to_test = "http://110.172.151.102/LMS/index.html?errorcode=4"
    
    # Give the Flask app time to start
    time.sleep(2)
    
    try:
        response = requests.post(
            "http://127.0.0.1:5000/predict", 
            json={"url": url_to_test},
            timeout=10
        )
        
        if response.status_code == 200:
            result = response.json()
            prediction = result.get("result", "unknown")
            
            print(f"URL: {url_to_test}")
            print(f"Result: {prediction.upper()}")
            
            if prediction.lower() == "safe":
                print("✅ SUCCESS! URL is now correctly classified as SAFE")
            else:
                print("❌ Issue: URL is still classified as PHISHING")
        else:
            print(f"❌ API Error: {response.status_code}")
            print(f"Response: {response.text}")
            
    except requests.exceptions.RequestException as e:
        print(f"❌ Connection error: {e}")
        print("Make sure the Flask app is running on port 5000")

if __name__ == "__main__":
    test_lms_url()