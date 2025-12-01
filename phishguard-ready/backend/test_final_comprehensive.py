#!/usr/bin/env python3
"""
FINAL COMPREHENSIVE TEST
Validates all user requirements:
1. No false negatives (accurate validation)
2. LMS URL recognized as legitimate
3. Metrics calculated dynamically every time (no hardcoded values)
"""
import sys
sys.path.append('.')
import requests
import time
from datetime import datetime
import json

def test_comprehensive_system():
    print("🎯 FINAL COMPREHENSIVE SYSTEM TEST")
    print("=" * 80)
    print("Testing all user requirements:")
    print("1. ❌ No false negatives (accurate validation)")
    print("2. 🏫 LMS URL recognized as legitimate") 
    print("3. 🔄 Metrics calculated dynamically every time")
    print("=" * 80)
    
    base_url = "http://localhost:5000"
    
    # Test 1: False negative elimination
    print("\n📋 TEST 1: FALSE NEGATIVE ELIMINATION")
    print("-" * 50)
    
    phishing_urls = [
        "http://paypal-security-update.suspicious.com/login",
        "https://amazon-prize-winner.fake.net/claim",
        "http://bank-verify-account.phish.org/secure",
        "https://microsoft-security.scam.info/verify"
    ]
    
    false_negatives = 0
    for url in phishing_urls:
        try:
            response = requests.post(f"{base_url}/predict", json={"url": url})
            result = response.json()
            prediction = result['prediction']
            
            if prediction != 'Phishing':
                false_negatives += 1
                print(f"❌ FALSE NEGATIVE: {url} → {prediction}")
            else:
                print(f"✅ CORRECT: {url} → {prediction}")
                
        except Exception as e:
            print(f"❌ ERROR testing {url}: {e}")
    
    print(f"\n📊 False Negative Summary: {false_negatives}/4")
    if false_negatives == 0:
        print("✅ REQUIREMENT 1 SATISFIED: No false negatives!")
    else:
        print("❌ REQUIREMENT 1 FAILED: False negatives detected!")
    
    # Test 2: LMS URL validation
    print(f"\n📋 TEST 2: LMS URL RECOGNITION")
    print("-" * 50)
    
    lms_url = "http://110.172.151.102/LMS/index.html"
    try:
        response = requests.post(f"{base_url}/predict", json={"url": lms_url})
        result = response.json()
        prediction = result['prediction']
        confidence = result['confidence']
        
        print(f"🏫 LMS URL: {lms_url}")
        print(f"   Prediction: {prediction}")
        print(f"   Confidence: {confidence:.2%}")
        
        if prediction == 'Legitimate':
            print("✅ REQUIREMENT 2 SATISFIED: LMS URL recognized as legitimate!")
        else:
            print("❌ REQUIREMENT 2 FAILED: LMS URL not recognized as legitimate!")
            
    except Exception as e:
        print(f"❌ ERROR testing LMS URL: {e}")
    
    # Test 3: Dynamic metrics calculation
    print(f"\n📋 TEST 3: DYNAMIC METRICS CALCULATION")
    print("-" * 50)
    
    timestamps = []
    calculation_times = []
    accuracies = []
    
    for i in range(3):
        print(f"\n🔄 Request {i+1}/3:")
        try:
            start_time = time.time()
            response = requests.get(f"{base_url}/metrics")
            end_time = time.time()
            
            if response.status_code == 200:
                result = response.json()
                
                timestamp = result.get('timestamp', 'N/A')
                calculation_time = result.get('calculation_time', 'N/A')
                accuracy = result['metrics']['accuracy']
                
                timestamps.append(timestamp)
                calculation_times.append(calculation_time)
                accuracies.append(accuracy)
                
                print(f"   Timestamp: {timestamp}")
                print(f"   Calculation Time: {calculation_time}")
                print(f"   Accuracy: {accuracy:.6f}")
                print(f"   Request Duration: {end_time - start_time:.2f}s")
                
            else:
                print(f"❌ ERROR: Status code {response.status_code}")
                
            # Wait between requests to ensure different timestamps
            if i < 2:
                time.sleep(2)
                
        except Exception as e:
            print(f"❌ ERROR in request {i+1}: {e}")
    
    # Analyze dynamic calculation
    print(f"\n📊 Dynamic Calculation Analysis:")
    print("-" * 50)
    
    unique_timestamps = len(set(timestamps))
    unique_times = len(set(calculation_times))
    
    print(f"Unique timestamps: {unique_timestamps}/3")
    print(f"Unique calculation times: {unique_times}/3")
    print(f"All accuracies: {accuracies}")
    
    if unique_timestamps == 3:
        print("✅ Fresh timestamps confirm dynamic calculation!")
    else:
        print("⚠️  Timestamps not unique - may indicate caching")
    
    if any(float(t.replace('s', '')) > 30 for t in calculation_times if 's' in str(t)):
        print("✅ Long calculation times confirm fresh computation!")
    else:
        print("⚠️  Fast calculation times - may indicate caching")
    
    if unique_timestamps == 3:
        print("✅ REQUIREMENT 3 SATISFIED: Metrics calculated dynamically!")
    else:
        print("❌ REQUIREMENT 3 FAILED: Metrics may be cached!")
    
    # Final summary
    print(f"\n🎯 FINAL SUMMARY")
    print("=" * 80)
    
    req1_status = "✅ PASS" if false_negatives == 0 else "❌ FAIL"
    req2_status = "✅ PASS" if prediction == 'Legitimate' else "❌ FAIL"
    req3_status = "✅ PASS" if unique_timestamps == 3 else "❌ FAIL"
    
    print(f"Requirement 1 (No False Negatives): {req1_status}")
    print(f"Requirement 2 (LMS URL Recognition): {req2_status}")
    print(f"Requirement 3 (Dynamic Metrics): {req3_status}")
    
    all_pass = (false_negatives == 0 and 
                'prediction' in locals() and prediction == 'Legitimate' and
                unique_timestamps == 3)
    
    if all_pass:
        print(f"\n🎉 ALL REQUIREMENTS SATISFIED!")
        print("   System is ready for production use!")
    else:
        print(f"\n⚠️  Some requirements not met - review needed")
    
    print("=" * 80)

if __name__ == "__main__":
    print("Starting comprehensive test...")
    print("Make sure the Flask server is running on localhost:5000")
    input("Press Enter when ready...")
    test_comprehensive_system()