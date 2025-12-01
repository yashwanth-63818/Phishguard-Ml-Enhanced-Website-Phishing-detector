#!/usr/bin/env python3
import requests
import time
import json

def test_dynamic_metrics_clearly():
    print("🔍 TESTING IF METRICS CHANGE DYNAMICALLY")
    print("=" * 70)
    print("Making 5 requests to /metrics endpoint to verify dynamic calculation\n")
    
    results = []
    
    for i in range(5):
        try:
            print(f"\n📊 Request #{i+1}:")
            print("  ⏳ Sending request...")
            
            start_time = time.time()
            response = requests.get('http://127.0.0.1:5000/metrics', timeout=20)
            end_time = time.time()
            
            if response.status_code == 200:
                data = response.json()
                metrics = data['metrics']
                
                result = {
                    'request': i+1,
                    'accuracy': metrics['accuracy'],
                    'cm_00': metrics['cm_00'],
                    'cm_01': metrics['cm_01'], 
                    'cm_10': metrics['cm_10'],
                    'cm_11': metrics['cm_11'],
                    'total_samples': metrics.get('total_samples', 0),
                    'response_time': round(end_time - start_time, 2),
                    'timestamp': data.get('timestamp', 'Unknown')
                }
                
                results.append(result)
                
                print(f"  ✅ Success! Response time: {result['response_time']}s")
                print(f"  🎯 Accuracy: {result['accuracy']:.6f}")
                print(f"  📊 Confusion Matrix: [{result['cm_00']}, {result['cm_01']}, {result['cm_10']}, {result['cm_11']}]")
                print(f"  📈 Total test samples: {result['total_samples']}")
                print(f"  ⏰ Timestamp: {result['timestamp']}")
                
            else:
                print(f"  ❌ HTTP Error {response.status_code}: {response.text}")
                
        except Exception as e:
            print(f"  ❌ Request failed: {e}")
        
        if i < 4:  # Don't wait after last request
            print("  ⏳ Waiting 1 second...")
            time.sleep(1)
    
    # Analysis
    print("\n" + "=" * 70)
    print("📊 ANALYSIS OF RESULTS")
    print("=" * 70)
    
    if len(results) >= 2:
        print("\n🔍 Checking for differences between requests:")
        
        has_changes = False
        
        # Check accuracy differences
        accuracies = [r['accuracy'] for r in results]
        if len(set(accuracies)) > 1:
            print(f"  ✅ ACCURACY CHANGED:")
            for i, acc in enumerate(accuracies, 1):
                print(f"     Request {i}: {acc:.6f}")
            has_changes = True
        else:
            print(f"  ➡️  Accuracy remained same: {accuracies[0]:.6f}")
        
        # Check confusion matrix differences
        cm_values = [(r['cm_00'], r['cm_01'], r['cm_10'], r['cm_11']) for r in results]
        if len(set(cm_values)) > 1:
            print(f"  ✅ CONFUSION MATRIX CHANGED:")
            for i, cm in enumerate(cm_values, 1):
                print(f"     Request {i}: TN={cm[0]}, FP={cm[1]}, FN={cm[2]}, TP={cm[3]}")
            has_changes = True
        else:
            print(f"  ➡️  Confusion matrix remained same: {cm_values[0]}")
        
        # Check sample sizes
        samples = [r['total_samples'] for r in results]
        if len(set(samples)) > 1:
            print(f"  ✅ SAMPLE SIZES CHANGED:")
            for i, sample in enumerate(samples, 1):
                print(f"     Request {i}: {sample} samples")
            has_changes = True
        else:
            print(f"  ➡️  Sample size remained same: {samples[0]} samples")
        
        print(f"\n🏆 CONCLUSION:")
        if has_changes:
            print("  ✅ METRICS ARE DYNAMIC - Values change with each request!")
            print("  ✅ This proves metrics are calculated fresh each time")
        else:
            print("  ⚠️  METRICS APPEAR STATIC - Same values returned each time")
            print("  ⚠️  This suggests either:")
            print("     1. Fixed random seeds in the code")
            print("     2. Caching mechanism")
            print("     3. Small dataset leading to identical samples")
        
    else:
        print("❌ Not enough successful requests to compare results")
    
    print(f"\n📋 Summary:")
    print(f"  Successful requests: {len(results)}/5")
    if results:
        avg_time = sum(r['response_time'] for r in results) / len(results)
        print(f"  Average response time: {avg_time:.2f}s")

if __name__ == '__main__':
    test_dynamic_metrics_clearly()