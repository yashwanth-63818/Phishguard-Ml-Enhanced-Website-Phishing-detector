#!/usr/bin/env python3
"""
Test the metrics endpoint to see the new format
"""
import requests
import json

def test_metrics_endpoint():
    print("🧪 TESTING METRICS ENDPOINT FORMAT")
    print("=" * 50)
    
    try:
        response = requests.get("http://localhost:5000/metrics", timeout=60)
        
        if response.status_code == 200:
            data = response.json()
            print("✅ Response received successfully!")
            print("\n📊 Response Structure:")
            print(json.dumps(data, indent=2))
            
            # Check if it has the expected structure
            if 'metrics' in data:
                print("\n✅ Metrics are nested under 'metrics' key - frontend should work!")
                metrics = data['metrics']
                print(f"\n📈 Key Metrics:")
                print(f"   Accuracy: {metrics.get('accuracy', 'N/A')}")
                print(f"   Precision (Normal): {metrics.get('precision_normal', 'N/A')}")
                print(f"   Precision (Phishing): {metrics.get('precision_phishing', 'N/A')}")
                print(f"   CM Values: {metrics.get('cm_00', 'N/A')}, {metrics.get('cm_01', 'N/A')}, {metrics.get('cm_10', 'N/A')}, {metrics.get('cm_11', 'N/A')}")
            else:
                print("\n⚠️  Metrics are at root level - frontend may not work correctly")
                
        else:
            print(f"❌ HTTP Error: {response.status_code}")
            print(f"Response: {response.text}")
            
    except Exception as e:
        print(f"❌ Error: {e}")

if __name__ == "__main__":
    test_metrics_endpoint()