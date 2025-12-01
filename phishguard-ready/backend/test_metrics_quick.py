#!/usr/bin/env python3
import requests
import time

def test_metrics_quick():
    print("Testing metrics endpoint...")
    try:
        start_time = time.time()
        response = requests.get('http://127.0.0.1:5000/metrics', timeout=30)
        end_time = time.time()
        
        print(f"Request took {end_time - start_time:.2f} seconds")
        print(f"Status: {response.status_code}")
        
        if response.status_code == 200:
            data = response.json()
            print("✅ Metrics endpoint working!")
            
            if 'metrics' in data:
                metrics = data['metrics']
                print(f"Accuracy: {metrics.get('accuracy', 'N/A')}")
                print(f"Confusion matrix 00: {metrics.get('cm_00', 'N/A')}")
            elif 'error' in data:
                print(f"❌ Server error: {data['error']}")
            else:
                print("⚠️ Unexpected response format")
                print(data)
        else:
            print(f"❌ HTTP error: {response.status_code}")
            print(response.text)
            
    except requests.exceptions.Timeout:
        print("❌ Request timed out - metrics calculation may be too slow")
    except requests.exceptions.ConnectionError:
        print("❌ Connection failed - server not running")
    except Exception as e:
        print(f"❌ Error: {e}")

if __name__ == '__main__':
    test_metrics_quick()