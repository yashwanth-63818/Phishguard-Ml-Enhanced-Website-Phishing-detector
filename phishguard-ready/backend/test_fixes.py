#!/usr/bin/env python3
"""
Test script to verify the PhishGuard fixes work correctly
"""
import requests
import json
import time

def test_phishguard_fixes():
    """Test both prediction and metrics endpoints"""
    print("🧪 Testing PhishGuard Fixes")
    print("=" * 50)
    
    base_url = "http://127.0.0.1:5000"
    
    # Test URLs
    phishing_urls = [
        "http://secure-login.paypal-verification.com",
        "http://update-account.amazon-security.net", 
        "http://verify-identity.microsoft-support.org"
    ]
    
    safe_urls = [
        "https://github.com",
        "https://google.com",
        "https://stackoverflow.com"
    ]
    
    print("🔍 1. Testing Prediction Logic...")
    print("-" * 30)
    
    # Test phishing detection
    print("Testing known phishing URLs:")
    for url in phishing_urls:
        try:
            response = requests.get(f"{base_url}/predict", params={'url': url}, timeout=10)
            if response.status_code == 200:
                result = response.json()
                prediction = result.get('prediction', 'Unknown')
                confidence = result.get('confidence', 0)
                status = "✅ PASS" if prediction == "Phishing" else "❌ FAIL"
                print(f"  {url[:60]}... → {prediction} ({confidence:.1%}) {status}")
            else:
                print(f"  {url} → Error {response.status_code}")
        except Exception as e:
            print(f"  {url} → Error: {str(e)[:50]}...")
    
    print("\nTesting legitimate URLs:")
    for url in safe_urls:
        try:
            response = requests.get(f"{base_url}/predict", params={'url': url}, timeout=10)
            if response.status_code == 200:
                result = response.json()
                prediction = result.get('prediction', 'Unknown')
                confidence = result.get('confidence', 0)
                status = "✅ PASS" if prediction == "Legitimate" else "❌ FAIL"
                print(f"  {url} → {prediction} ({confidence:.1%}) {status}")
            else:
                print(f"  {url} → Error {response.status_code}")
        except Exception as e:
            print(f"  {url} → Error: {str(e)[:50]}...")
    
    print("\n📊 2. Testing Dashboard Metrics...")
    print("-" * 30)
    
    try:
        response = requests.get(f"{base_url}/metrics", timeout=10)
        if response.status_code == 200:
            metrics = response.json()
            if 'metrics' in metrics:
                m = metrics['metrics']
                print("✅ Metrics loaded successfully:")
                print(f"  Accuracy: {m.get('accuracy', 0):.1%}")
                print(f"  Precision (Phishing): {m.get('precision_phishing', 0):.1%}")
                print(f"  Recall (Phishing): {m.get('recall_phishing', 0):.1%}")
                print(f"  Confusion Matrix:")
                print(f"    TN: {m.get('cm_00', 0)}, FP: {m.get('cm_01', 0)}")
                print(f"    FN: {m.get('cm_10', 0)}, TP: {m.get('cm_11', 0)}")
                
                # Check if values are non-zero
                if m.get('accuracy', 0) > 0:
                    print("✅ Dashboard should show proper percentages (not 0%)")
                else:
                    print("❌ Dashboard might still show 0%")
            else:
                print(f"❌ No metrics in response: {metrics}")
        else:
            print(f"❌ Metrics request failed: {response.status_code}")
            print(f"Response: {response.text[:200]}...")
    except Exception as e:
        print(f"❌ Metrics test failed: {e}")
    
    print("\n🏁 Test Summary")
    print("=" * 50)
    print("1. Start Flask server: python app.py")
    print("2. Open dashboard: http://127.0.0.1:5000")
    print("3. Verify metrics show actual percentages (not 0%)")
    print("4. Test phishing URLs return 'Phishing' classification")

if __name__ == "__main__":
    print("⏳ Waiting 3 seconds for server to be ready...")
    time.sleep(3)
    test_phishguard_fixes()