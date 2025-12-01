#!/usr/bin/env python3
import requests
import json

def test_metrics_endpoint():
    try:
        response = requests.get('http://127.0.0.1:5000/metrics', timeout=10)
        print(f"Status: {response.status_code}")
        if response.status_code == 200:
            data = response.json()
            print("Response received successfully!")
            print(json.dumps(data, indent=2))
        else:
            print(f"Error: {response.text}")
    except requests.exceptions.ConnectionError:
        print("❌ Connection failed - server not running")
    except Exception as e:
        print(f"❌ Error: {e}")

def test_health_endpoint():
    try:
        response = requests.get('http://127.0.0.1:5000/health', timeout=5)
        print(f"Health Status: {response.status_code}")
        if response.status_code == 200:
            print("✅ Server is running")
            print(response.json())
        else:
            print(f"❌ Health check failed: {response.text}")
    except requests.exceptions.ConnectionError:
        print("❌ Health check failed - server not running")
    except Exception as e:
        print(f"❌ Health error: {e}")

if __name__ == '__main__':
    print("Testing server endpoints...")
    test_health_endpoint()
    print("\n" + "="*50)
    test_metrics_endpoint()