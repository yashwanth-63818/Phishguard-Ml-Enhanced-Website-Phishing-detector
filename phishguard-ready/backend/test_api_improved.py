#!/usr/bin/env python3
"""
Test the improved API to verify false positive reduction
"""
import requests
import json
import time

def test_improved_api():
    base_url = "http://127.0.0.1:5000"
    
    print("🧪 Testing PhishGuard API - False Positive Reduction")
    print("=" * 60)
    
    # Test cases that previously might have been false positives
    test_cases = [
        # Should be SAFE (legitimate sites)
        ("https://www.google.com", "SAFE", "Google"),
        ("https://github.com", "SAFE", "GitHub"),
        ("https://stackoverflow.com", "SAFE", "Stack Overflow"),
        ("https://www.microsoft.com", "SAFE", "Microsoft"),
        ("https://example.com", "SAFE", "Example.com"),
        ("http://localhost:3000", "SAFE", "Localhost"),
        ("https://www.wikipedia.org", "SAFE", "Wikipedia"),
        ("https://www.paypal.com", "SAFE", "PayPal"),
        ("https://mail.google.com", "SAFE", "Gmail"),
        ("https://docs.microsoft.com", "SAFE", "MS Docs"),
        
        # Should be PHISHING (suspicious sites)
        ("http://google-security-alert.tk/verify", "PHISHING", "Fake Google"),
        ("https://paypal-verification.cf/login", "PHISHING", "Fake PayPal"),
        ("http://secure-amazon-update.ml/account", "PHISHING", "Fake Amazon"),
    ]
    
    correct_predictions = 0
    false_positives = 0
    false_negatives = 0
    
    print("\n🔍 API Test Results:")
    print("-" * 60)
    
    for url, expected, description in test_cases:
        try:
            response = requests.post(f"{base_url}/predict", 
                                   json={"url": url}, 
                                   timeout=10)
            
            if response.status_code == 200:
                result = response.json()
                prediction = result.get("result", "unknown").upper()
                
                # Check result
                if prediction == expected:
                    status = "✅ CORRECT"
                    correct_predictions += 1
                else:
                    if expected == "SAFE" and prediction == "PHISHING":
                        status = "❌ FALSE POSITIVE"
                        false_positives += 1
                    elif expected == "PHISHING" and prediction == "SAFE":
                        status = "❌ FALSE NEGATIVE"  
                        false_negatives += 1
                    else:
                        status = "❌ WRONG"
                
                print(f"{status}")
                print(f"  {description:<20} | Expected: {expected:<8} | Got: {prediction}")
                
            else:
                print(f"❌ API Error for {description}: {response.status_code}")
                
        except requests.exceptions.RequestException as e:
            print(f"❌ Connection error for {description}: {e}")
        
        time.sleep(0.1)
    
    total_tests = len(test_cases)
    accuracy = (correct_predictions / total_tests) * 100
    fp_rate = (false_positives / total_tests) * 100
    fn_rate = (false_negatives / total_tests) * 100
    
    print("\n" + "=" * 60)
    print("📊 TEST RESULTS SUMMARY")
    print("=" * 60)
    print(f"Total Tests: {total_tests}")
    print(f"Correct Predictions: {correct_predictions}")
    print(f"False Positives: {false_positives} ({fp_rate:.1f}%)")
    print(f"False Negatives: {false_negatives} ({fn_rate:.1f}%)")
    print(f"Overall Accuracy: {accuracy:.1f}%")
    
    print("\n📈 FALSE POSITIVE ANALYSIS:")
    if fp_rate == 0:
        print("🎉 EXCELLENT: No false positives detected!")
    elif fp_rate <= 5:
        print("👍 VERY GOOD: Very low false positive rate")
    elif fp_rate <= 10:
        print("✅ GOOD: Acceptable false positive rate")
    elif fp_rate <= 20:
        print("⚠️  FAIR: Moderate false positive rate")
    else:
        print("🚨 POOR: High false positive rate")
    
    print("\n🛡️  SECURITY ANALYSIS:")
    if fn_rate == 0:
        print("🎯 PERFECT: All phishing sites detected!")
    elif fn_rate <= 5:
        print("🛡️  EXCELLENT: Very few phishing sites missed")
    elif fn_rate <= 10:
        print("👍 GOOD: Most phishing sites detected")
    else:
        print("⚠️  WARNING: Some phishing sites missed")

if __name__ == "__main__":
    test_improved_api()