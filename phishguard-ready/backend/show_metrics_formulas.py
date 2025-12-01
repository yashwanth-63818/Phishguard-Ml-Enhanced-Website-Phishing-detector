#!/usr/bin/env python3
"""
PHISHGUARD METRICS FORMULAS/EQUATIONS REFERENCE
This file shows exactly where and how each metric is calculated in the code.
"""

print("🔢 PHISHGUARD METRICS FORMULAS & EQUATIONS")
print("=" * 80)

print("""
📂 LOCATION: app.py, lines 358-383 (in /metrics endpoint)

🧮 MATHEMATICAL FORMULAS USED:

1. ACCURACY (sklearn.metrics.accuracy_score):
   Formula: (TP + TN) / (TP + TN + FP + FN)
   Code: accuracy = accuracy_score(y_test, y_pred)
   Manual verification: calculated_accuracy = (tp + tn) / (tp + tn + fp + fn)

2. PRECISION (sklearn.metrics.precision_score):
   Formula: TP / (TP + FP)
   Code for Phishing: precision_phishing = precision_score(y_test, y_pred, pos_label=0)
   Code for Normal:   precision_normal = precision_score(y_test, y_pred, pos_label=1)

3. RECALL/SENSITIVITY (sklearn.metrics.recall_score):
   Formula: TP / (TP + FN)
   Code for Phishing: recall_phishing = recall_score(y_test, y_pred, pos_label=0)
   Code for Normal:   recall_normal = recall_score(y_test, y_pred, pos_label=1)

4. F1-SCORE (sklearn.metrics.f1_score):
   Formula: 2 * (Precision × Recall) / (Precision + Recall)
   Code for Phishing: f1_phishing = f1_score(y_test, y_pred, pos_label=0)
   Code for Normal:   f1_normal = f1_score(y_test, y_pred, pos_label=1)

5. CONFUSION MATRIX (sklearn.metrics.confusion_matrix):
   Structure: cm[actual][predicted]
   Code: cm = confusion_matrix(y_test, y_pred)
   
   Matrix extraction:
   tp = int(cm[0, 0])  # True Positives (Phishing → Phishing)
   fn = int(cm[0, 1])  # False Negatives (Phishing → Normal)
   fp = int(cm[1, 0])  # False Positives (Normal → Phishing)
   tn = int(cm[1, 1])  # True Negatives (Normal → Normal)

📍 CLASS LABELS:
   0 = Phishing (Positive class)
   1 = Normal/Safe (Negative class)

🔄 CALCULATION PROCESS:
   1. Load model and data
   2. Extract features from URLs: X = df['URL'].apply(extract_features_from_url)
   3. Split data: X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)
   4. Make predictions: y_pred = model.predict(X_test)
   5. Calculate all metrics using sklearn functions
   6. Manual verification of accuracy formula
   7. Return metrics in JSON format

⏱️  DYNAMIC CALCULATION:
   - No hardcoded values
   - Fresh calculation every request
   - Takes ~30-40 seconds for full dataset
   - Uses actual model predictions vs ground truth

""")

print("📊 EXAMPLE CALCULATION:")
print("-" * 50)

# Show example with actual values
tp, fn, fp, tn = 19847, 277, 116, 26919
total = tp + fn + fp + tn

accuracy = (tp + tn) / total
precision_phishing = tp / (tp + fp) if (tp + fp) > 0 else 0
recall_phishing = tp / (tp + fn) if (tp + fn) > 0 else 0
f1_phishing = 2 * (precision_phishing * recall_phishing) / (precision_phishing + recall_phishing) if (precision_phishing + recall_phishing) > 0 else 0

precision_normal = tn / (tn + fn) if (tn + fn) > 0 else 0  
recall_normal = tn / (tn + fp) if (tn + fp) > 0 else 0
f1_normal = 2 * (precision_normal * recall_normal) / (precision_normal + recall_normal) if (precision_normal + recall_normal) > 0 else 0

print(f"Using recent actual values:")
print(f"TP={tp}, FN={fn}, FP={fp}, TN={tn}, Total={total}")
print()
print(f"Accuracy = (TP + TN) / Total = ({tp} + {tn}) / {total} = {accuracy:.6f}")
print(f"Precision (Phishing) = TP / (TP + FP) = {tp} / ({tp} + {fp}) = {precision_phishing:.6f}")
print(f"Recall (Phishing) = TP / (TP + FN) = {tp} / ({tp} + {fn}) = {recall_phishing:.6f}")
print(f"F1 (Phishing) = 2 * (P × R) / (P + R) = 2 * ({precision_phishing:.6f} × {recall_phishing:.6f}) / ({precision_phishing:.6f} + {recall_phishing:.6f}) = {f1_phishing:.6f}")
print()
print(f"Precision (Normal) = TN / (TN + FN) = {tn} / ({tn} + {fn}) = {precision_normal:.6f}")
print(f"Recall (Normal) = TN / (TN + FP) = {tn} / ({tn} + {fp}) = {recall_normal:.6f}")
print(f"F1 (Normal) = 2 * (P × R) / (P + R) = {f1_normal:.6f}")

print()
print("🎯 ALL FORMULAS ARE IMPLEMENTED USING SKLEARN FUNCTIONS")
print("   No manual calculations (except for verification)")
print("   Ensures mathematical accuracy and industry standards")
print("=" * 80)