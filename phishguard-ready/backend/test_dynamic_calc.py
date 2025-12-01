#!/usr/bin/env python3
import requests
import time

def test_dynamic_metrics():
    print("Testing if metrics are calculated dynamically...")
    print("Making 3 requests to see if values change:\n")
    
    for i in range(3):
        try:
            print(f"Request {i+1}:")
            response = requests.get('http://127.0.0.1:5000/metrics', timeout=15)
            if response.status_code == 200:
                data = response.json()
                metrics = data['metrics']
                print(f"  Accuracy: {metrics['accuracy']:.6f}")
                print(f"  CM_00: {metrics['cm_00']}")
                print(f"  CM_11: {metrics['cm_11']}")
                print(f"  Calc time: {data.get('calculation_time', 'N/A')}")
            else:
                print(f"  Error: {response.status_code}")
            print()
            time.sleep(1)
        except Exception as e:
            print(f"  Error: {e}\n")

if __name__ == '__main__':
    test_dynamic_metrics()