#!/usr/bin/env python3
"""
Test metrics calculation directly
"""
import sys
sys.path.append('.')
import pandas as pd
import joblib
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, confusion_matrix
from my_features import extract_features_from_url

def test_metrics_calculation():
    print("🧪 TESTING METRICS CALCULATION DIRECTLY")
    print("=" * 50)
    
    try:
        # Load model and data
        print("📊 Loading model and data...")
        model = joblib.load("phishing_model.pkl")
        df = pd.read_csv("phishing_data.csv")
        print(f"✅ Model loaded: {type(model).__name__}")
        print(f"✅ Data loaded: {len(df)} samples")
        
        # Extract features
        print("🔄 Extracting features...")
        X = df['URL'].apply(extract_features_from_url).tolist()
        y = df['label']
        
        # Split data (same as training)
        X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)
        print(f"📊 Test set size: {len(X_test)} samples")
        
        # Make predictions
        print("🔮 Making predictions...")
        y_pred = model.predict(X_test)
        
        # Calculate metrics
        print("📈 Calculating metrics...")
        accuracy = accuracy_score(y_test, y_pred)
        
        # For binary classification (0=phishing, 1=normal/safe)
        precision_phishing = precision_score(y_test, y_pred, pos_label=0, zero_division=0)
        recall_phishing = recall_score(y_test, y_pred, pos_label=0, zero_division=0)
        f1_phishing = f1_score(y_test, y_pred, pos_label=0, zero_division=0)
        
        precision_normal = precision_score(y_test, y_pred, pos_label=1, zero_division=0)
        recall_normal = recall_score(y_test, y_pred, pos_label=1, zero_division=0)
        f1_normal = f1_score(y_test, y_pred, pos_label=1, zero_division=0)
        
        # Confusion matrix
        cm = confusion_matrix(y_test, y_pred)
        print(f"📊 Confusion Matrix:")
        print(f"    {cm}")
        
        print("\n📈 CALCULATED METRICS:")
        print("-" * 50)
        print(f"Accuracy:              {accuracy:.4f}")
        print(f"Precision (Normal):    {precision_normal:.4f}")
        print(f"Recall (Normal):       {recall_normal:.4f}")
        print(f"F1 Score (Normal):     {f1_normal:.4f}")
        print(f"Precision (Phishing):  {precision_phishing:.4f}")
        print(f"Recall (Phishing):     {recall_phishing:.4f}")
        print(f"F1 Score (Phishing):   {f1_phishing:.4f}")
        
        print(f"\n🔢 CONFUSION MATRIX BREAKDOWN:")
        print("-" * 50)
        print(f"Total Test Samples: {len(y_test)}")
        print(f"Phishing Samples:   {sum(y_test == 0)}")
        print(f"Normal Samples:     {sum(y_test == 1)}")
        print(f"Correct Predictions: {sum(y_test == y_pred)}")
        print(f"Wrong Predictions:   {sum(y_test != y_pred)}")
        
        print("\n✅ Metrics calculation test completed!")
        
    except Exception as e:
        print(f"❌ Error in metrics calculation: {str(e)}")
        import traceback
        traceback.print_exc()

if __name__ == "__main__":
    test_metrics_calculation()