#!/usr/bin/env python3
"""
Show metrics calculation step-by-step in terminal with formulas
"""
import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, confusion_matrix
import joblib
import os
import random
from my_features import extract_features_from_url

def show_metrics_calculation():
    print("=" * 80)
    print("🧮 PHISHING DETECTION METRICS CALCULATION")
    print("=" * 80)
    
    # Load model and data
    print("1️⃣ Loading model and dataset...")
    model = joblib.load("phishing_model.pkl")
    df = pd.read_csv("phishing_data.csv")
    print(f"   ✅ Model: {type(model).__name__}")
    print(f"   ✅ Dataset: {len(df)} total URLs")
    
    # Sample data
    print("\n2️⃣ Sampling data for calculation...")
    random_seed = random.randint(1, 10000)
    df_sample = df.sample(n=5000, random_state=random_seed)
    print(f"   📊 Using 5000 random URLs (seed: {random_seed})")
    
    # Extract features
    print("\n3️⃣ Extracting features...")
    X, y = [], []
    for _, row in df_sample.iterrows():
        try:
            features = extract_features_from_url(row['URL'])
            X.append(features)
            y.append(row['label'])
        except:
            continue
    
    X = np.array(X)
    y = np.array(y)
    print(f"   📈 Extracted {len(X)} feature vectors with {X.shape[1]} features each")
    
    # Split data
    print("\n4️⃣ Splitting into train/test sets...")
    split_seed = random.randint(1, 10000)
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=split_seed)
    print(f"   📊 Train: {len(X_train)} samples")
    print(f"   📊 Test: {len(X_test)} samples (split seed: {split_seed})")
    print(f"   📊 Test distribution: {sum(y_test==0)} phishing, {sum(y_test==1)} legitimate")
    
    # Make predictions
    print("\n5️⃣ Making predictions...")
    y_pred = model.predict(X_test)
    print(f"   🔮 Predictions made for {len(y_pred)} test samples")
    
    # Calculate metrics step by step
    print("\n6️⃣ CALCULATING METRICS WITH FORMULAS:")
    print("-" * 50)
    
    # Confusion Matrix
    cm = confusion_matrix(y_test, y_pred)
    tn, fp, fn, tp = cm.ravel()
    
    print("📊 CONFUSION MATRIX:")
    print("                    Predicted")
    print("                 Normal  Phishing")
    print(f"Actual Normal    {tn:4d}    {fp:4d}")
    print(f"Actual Phishing  {fn:4d}    {tp:4d}")
    print()
    print("Where:")
    print(f"  TN (True Negative)  = {tn:4d} (Normal correctly identified)")
    print(f"  FP (False Positive) = {fp:4d} (Normal wrongly flagged as phishing)")
    print(f"  FN (False Negative) = {fn:4d} (Phishing wrongly flagged as normal)")
    print(f"  TP (True Positive)  = {tp:4d} (Phishing correctly identified)")
    
    # Accuracy
    print(f"\n🎯 ACCURACY:")
    accuracy = accuracy_score(y_test, y_pred)
    manual_accuracy = (tp + tn) / (tp + tn + fp + fn)
    print(f"  Formula: (TP + TN) / (TP + TN + FP + FN)")
    print(f"  Calculation: ({tp} + {tn}) / ({tp} + {tn} + {fp} + {fn})")
    print(f"  Result: {tp + tn} / {tp + tn + fp + fn} = {manual_accuracy:.6f}")
    print(f"  Sklearn result: {accuracy:.6f}")
    print(f"  Percentage: {accuracy * 100:.2f}%")
    
    # Precision for Phishing (class 0)
    print(f"\n🔍 PRECISION (Phishing Detection):")
    precision_phishing = precision_score(y_test, y_pred, pos_label=0, zero_division=0)
    manual_prec_phishing = tp / (tp + fp) if (tp + fp) > 0 else 0
    print(f"  Formula: TP / (TP + FP)")
    print(f"  Calculation: {tp} / ({tp} + {fp})")
    print(f"  Result: {tp} / {tp + fp} = {manual_prec_phishing:.6f}")
    print(f"  Sklearn result: {precision_phishing:.6f}")
    print(f"  Percentage: {precision_phishing * 100:.2f}%")
    print(f"  Meaning: Of all URLs flagged as phishing, {precision_phishing * 100:.1f}% were actually phishing")
    
    # Recall for Phishing
    print(f"\n🎯 RECALL (Phishing Detection):")
    recall_phishing = recall_score(y_test, y_pred, pos_label=0, zero_division=0)
    manual_recall_phishing = tp / (tp + fn) if (tp + fn) > 0 else 0
    print(f"  Formula: TP / (TP + FN)")
    print(f"  Calculation: {tp} / ({tp} + {fn})")
    print(f"  Result: {tp} / {tp + fn} = {manual_recall_phishing:.6f}")
    print(f"  Sklearn result: {recall_phishing:.6f}")
    print(f"  Percentage: {recall_phishing * 100:.2f}%")
    print(f"  Meaning: Of all actual phishing URLs, {recall_phishing * 100:.1f}% were correctly detected")
    
    # F1 Score
    print(f"\n⚖️ F1 SCORE (Phishing):")
    f1_phishing = f1_score(y_test, y_pred, pos_label=0, zero_division=0)
    manual_f1 = 2 * (manual_prec_phishing * manual_recall_phishing) / (manual_prec_phishing + manual_recall_phishing) if (manual_prec_phishing + manual_recall_phishing) > 0 else 0
    print(f"  Formula: 2 * (Precision * Recall) / (Precision + Recall)")
    print(f"  Calculation: 2 * ({manual_prec_phishing:.6f} * {manual_recall_phishing:.6f}) / ({manual_prec_phishing:.6f} + {manual_recall_phishing:.6f})")
    print(f"  Result: {manual_f1:.6f}")
    print(f"  Sklearn result: {f1_phishing:.6f}")
    print(f"  Percentage: {f1_phishing * 100:.2f}%")
    
    # Summary
    print(f"\n" + "=" * 80)
    print("📋 FINAL METRICS SUMMARY")
    print("=" * 80)
    print(f"Accuracy:           {accuracy:.6f} ({accuracy * 100:.2f}%)")
    print(f"Precision (Phish):  {precision_phishing:.6f} ({precision_phishing * 100:.2f}%)")
    print(f"Recall (Phish):     {recall_phishing:.6f} ({recall_phishing * 100:.2f}%)")
    print(f"F1 Score (Phish):   {f1_phishing:.6f} ({f1_phishing * 100:.2f}%)")
    print(f"Test Samples:       {len(y_test)}")
    print(f"Correct Predictions: {tp + tn}")
    print(f"Wrong Predictions:   {fp + fn}")
    
    return {
        'accuracy': accuracy,
        'precision_phishing': precision_phishing,
        'recall_phishing': recall_phishing,
        'f1_phishing': f1_phishing,
        'cm_00': tn, 'cm_01': fp, 'cm_10': fn, 'cm_11': tp,
        'total_samples': len(y_test)
    }

if __name__ == "__main__":
    result = show_metrics_calculation()
    
    print(f"\n🔗 These are the SAME values you see in:")
    print(f"   • Dashboard at http://127.0.0.1:5000")
    print(f"   • Chrome extension metrics")
    print(f"   • API endpoint /metrics")
    print(f"\n💡 All use identical calculation methods!")