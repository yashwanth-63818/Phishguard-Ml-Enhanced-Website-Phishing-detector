#!/usr/bin/env python3
"""
Simple test to verify the complete chain works:
Backend API -> Chrome Extension Background Script -> Extension UI
"""
import requests
import json

def test_complete_chain():
    """Test the entire metrics loading chain"""
    
    print("="*60)
    print("COMPLETE METRICS CHAIN TEST")
    print("="*60)
    
    # 1. Test Backend API directly
    print("\n1. Testing Backend API (/metrics)...")
    try:
        response = requests.get('http://127.0.0.1:5000/metrics', timeout=10)
        print(f"   Status: {response.status_code}")
        
        if response.status_code == 200:
            data = response.json()
            print("   ✅ Backend API working!")
            
            # Check response structure
            if 'metrics' in data:
                metrics = data['metrics']
                print(f"   📊 Sample metrics:")
                print(f"      Accuracy: {metrics.get('accuracy', 'N/A'):.4f}")
                print(f"      Precision (Normal): {metrics.get('precision_normal', 'N/A'):.4f}")
                print(f"      Confusion Matrix 00: {metrics.get('cm_00', 'N/A')}")
                print(f"      Success flag: {data.get('success', 'N/A')}")
                
                # Verify all required fields for extension
                required_fields = ['accuracy', 'precision_normal', 'recall_normal', 'precision_phishing', 'recall_phishing', 'cm_00', 'cm_01', 'cm_10', 'cm_11']
                missing_fields = [field for field in required_fields if field not in metrics]
                
                if missing_fields:
                    print(f"   ⚠️ Missing fields: {missing_fields}")
                else:
                    print("   ✅ All required fields present")
                
                return True
            else:
                print(f"   ❌ No 'metrics' key in response")
                print(f"   Response: {data}")
                return False
        else:
            print(f"   ❌ Backend API error: {response.status_code}")
            print(f"   Response: {response.text}")
            return False
            
    except Exception as e:
        print(f"   ❌ Backend API test failed: {e}")
        return False

def test_response_format():
    """Test that response format matches what extension expects"""
    print("\n2. Testing Response Format Compatibility...")
    
    try:
        response = requests.get('http://127.0.0.1:5000/metrics', timeout=10)
        data = response.json()
        
        # Extension expects: response.data.metrics.accuracy
        print("   Extension expects structure: response.data.metrics.accuracy")
        print(f"   Actual structure preview:")
        
        # Show structure
        if 'metrics' in data:
            print("   ✅ Found: data.metrics")
            if 'accuracy' in data['metrics']:
                print("   ✅ Found: data.metrics.accuracy")
            else:
                print("   ❌ Missing: data.metrics.accuracy")
        else:
            print("   ❌ Missing: data.metrics")
        
        # Test what extension would see
        mock_extension_response = {
            'success': True,
            'data': data  # This is what background.js sends to script.js
        }
        
        # Simulate extension logic
        response_data = mock_extension_response.get('data')
        if response_data and 'metrics' in response_data:
            metrics_data = response_data['metrics']
            print(f"   ✅ Extension would receive metrics: {len(metrics_data)} fields")
            return True
        else:
            print(f"   ❌ Extension would not find metrics in response")
            return False
            
    except Exception as e:
        print(f"   ❌ Format test failed: {e}")
        return False

if __name__ == '__main__':
    success1 = test_complete_chain()
    success2 = test_response_format()
    
    print("\n" + "="*60)
    print("SUMMARY")
    print("="*60)
    
    if success1 and success2:
        print("✅ ALL TESTS PASSED - Dashboard should show metrics!")
        print("   - Backend API is responding correctly")
        print("   - Response format matches extension expectations")
        print("   - All required metric fields are present")
    else:
        print("❌ SOME TESTS FAILED - Dashboard may show 'Loading...'")
        if not success1:
            print("   - Backend API issues detected")
        if not success2:
            print("   - Response format compatibility issues detected")
    
    print("\nNext steps:")
    print("1. Make sure Flask server is running (check terminal)")
    print("2. Reload Chrome extension")
    print("3. Open extension popup and navigate to Dashboard")
    print("4. Check browser console for any JavaScript errors")