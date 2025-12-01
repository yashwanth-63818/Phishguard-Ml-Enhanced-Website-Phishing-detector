#!/usr/bin/env python3
"""
Test the Flask API directly with improved logic
"""
import requests
import json
import time

def test_api():
    base_url = "http://127.0.0.1:5000"
    
    # Test URLs
    test_cases = [
        ("https://www.google.com", "SAFE"),
        ("https://github.com", "SAFE"),
        ("https://stackoverflow.com", "SAFE"),
        ("http://localhost:3000", "SAFE"),
        ("https://example.com", "SAFE"),
        ("http://google-security-alert.tk/verify", "PHISHING"),
        ("https://paypal-verification.cf/login", "PHISHING"),
    ]
    
    print("🧪 Testing PhishGuard API with improved logic...")
    print("-" * 60)
    
    for url, expected in test_cases:
        try:
            response = requests.post(f"{base_url}/predict", 
                                   json={"url": url}, 
                                   timeout=10)
            
            if response.status_code == 200:
                result = response.json()
                prediction = result.get("result", "unknown").upper()
                
                status = "✅ CORRECT" if prediction == expected else "❌ WRONG"
                print(f"{status}")
                print(f"URL: {url}")
                print(f"Expected: {expected} | Got: {prediction}")
                print("-" * 60)
            else:
                print(f"❌ API Error for {url}: {response.status_code}")
                print(f"Response: {response.text}")
                print("-" * 60)
                
        except requests.exceptions.RequestException as e:
            print(f"❌ Connection error for {url}: {e}")
            print("-" * 60)
        
        time.sleep(0.1)  # Small delay between requests

if __name__ == "__main__":
    test_api()