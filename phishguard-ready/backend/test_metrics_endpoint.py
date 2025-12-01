#!/usr/bin/env python3
"""
Test the metrics endpoint to verify real calculations
"""
import requests
import time

def test_metrics_endpoint():
    print("🧪 TESTING METRICS ENDPOINT")
    print("=" * 40)
    
    base_url = "http://127.0.0.1:5000"
    
    # Test metrics endpoint
    try:
        print("📊 Requesting metrics...")
        response = requests.get(f"{base_url}/metrics")
        
        if response.status_code == 200:
            metrics = response.json()
            print("✅ Metrics retrieved successfully!")
            print("\n📈 CALCULATED METRICS:")
            print("-" * 40)
            print(f"Accuracy:              {metrics['accuracy']:.4f}")
            print(f"Precision (Normal):    {metrics['precision_normal']:.4f}")
            print(f"Recall (Normal):       {metrics['recall_normal']:.4f}")
            print(f"F1 Score (Normal):     {metrics['f1_normal']:.4f}")
            print(f"Precision (Phishing):  {metrics['precision_phishing']:.4f}")
            print(f"Recall (Phishing):     {metrics['recall_phishing']:.4f}")
            print(f"F1 Score (Phishing):   {metrics['f1_phishing']:.4f}")
            
            print(f"\n🔢 CONFUSION MATRIX:")
            print("-" * 40)
            print(f"True Positives (Phishing correctly detected):  {metrics['cm_00']}")
            print(f"False Negatives (Phishing missed):             {metrics['cm_01']}")
            print(f"False Positives (Safe flagged as phishing):    {metrics['cm_10']}")
            print(f"True Negatives (Safe correctly identified):    {metrics['cm_11']}")
            
            # Check if error field exists (fallback was used)
            if 'error' in metrics:
                print(f"\n⚠️  Warning: {metrics['error']}")
                
        else:
            print(f"❌ Failed to get metrics: HTTP {response.status_code}")
            
    except requests.exceptions.ConnectionError:
        print("❌ Cannot connect to Flask app. Please start the app first:")
        print("   Run: py app.py")
    except Exception as e:
        print(f"❌ Error testing metrics: {e}")

if __name__ == "__main__":
    test_metrics_endpoint()