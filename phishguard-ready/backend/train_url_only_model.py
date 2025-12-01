#!/usr/bin/env python3
"""
Retrain model using only URL-based features (no web scraping)
This ensures the model matches our feature extraction capabilities
"""
import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from xgboost import XGBClassifier
from sklearn.tree import DecisionTreeClassifier
from sklearn.metrics import accuracy_score, classification_report
import joblib
from my_features import extract_features_from_url

def train_url_only_model():
    print("🔄 RETRAINING MODEL WITH URL-ONLY FEATURES")
    print("=" * 60)
    
    # Load dataset
    df = pd.read_csv("phishing_data.csv")
    print(f"✅ Loaded dataset: {df.shape[0]} URLs")
    print(f"Label distribution: {df.label.value_counts().to_dict()}")
    
    # Extract features for all URLs using our function
    print("🔍 Extracting URL-based features...")
    X = []
    y = []
    
    # Process in batches to show progress
    batch_size = 1000
    for i in range(0, len(df), batch_size):
        batch_end = min(i + batch_size, len(df))
        batch = df.iloc[i:batch_end]
        
        for idx, row in batch.iterrows():
            try:
                features = extract_features_from_url(row['URL'])
                X.append(features)
                y.append(row['label'])
                
                if len(X) % 5000 == 0:
                    print(f"   Processed {len(X)} URLs...")
                    
            except Exception as e:
                print(f"   Error processing {row['URL']}: {e}")
    
    X = np.array(X)
    y = np.array(y)
    
    print(f"✅ Feature extraction complete: {X.shape[0]} samples, {X.shape[1]} features")
    
    # Split data
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )
    
    print(f"📊 Training set: {X_train.shape[0]} samples")
    print(f"📊 Test set: {X_test.shape[0]} samples")
    
    models = {}
    accuracies = {}
    
    # Train XGBoost
    print(f"\n🚀 Training XGBoost...")
    xgb_model = XGBClassifier(
        n_estimators=100,
        max_depth=6,
        learning_rate=0.1,
        random_state=42,
        use_label_encoder=False,
        eval_metric='logloss',
        verbosity=0
    )
    xgb_model.fit(X_train, y_train)
    y_pred_xgb = xgb_model.predict(X_test)
    acc_xgb = accuracy_score(y_test, y_pred_xgb)
    
    models['XGBoost'] = xgb_model
    accuracies['XGBoost'] = acc_xgb
    print(f"✅ XGBoost Accuracy: {acc_xgb:.4f}")
    
    # Train Random Forest
    print(f"\n🌲 Training Random Forest...")
    rf_model = RandomForestClassifier(
        n_estimators=100,
        max_depth=10,
        random_state=42
    )
    rf_model.fit(X_train, y_train)
    y_pred_rf = rf_model.predict(X_test)
    acc_rf = accuracy_score(y_test, y_pred_rf)
    
    models['Random Forest'] = rf_model
    accuracies['Random Forest'] = acc_rf
    print(f"✅ Random Forest Accuracy: {acc_rf:.4f}")
    
    # Train Decision Tree
    print(f"\n🌳 Training Decision Tree...")
    dt_model = DecisionTreeClassifier(
        max_depth=15,
        random_state=42
    )
    dt_model.fit(X_train, y_train)
    y_pred_dt = dt_model.predict(X_test)
    acc_dt = accuracy_score(y_test, y_pred_dt)
    
    models['Decision Tree'] = dt_model
    accuracies['Decision Tree'] = acc_dt
    print(f"✅ Decision Tree Accuracy: {acc_dt:.4f}")
    
    # Select best model
    best_model_name = max(accuracies.keys(), key=lambda k: accuracies[k])
    best_model = models[best_model_name]
    best_accuracy = accuracies[best_model_name]
    
    print(f"\n🏆 Best Model: {best_model_name}")
    print(f"🎯 Best Accuracy: {best_accuracy:.4f}")
    
    # Save the best model
    joblib.dump(best_model, "phishing_model.pkl")
    print(f"✅ Best model saved as phishing_model.pkl")
    
    # Test on sample URLs
    print(f"\n🧪 Testing on sample URLs:")
    test_urls = [
        ("https://google.com", "Should be SAFE"),
        ("https://github.com", "Should be SAFE"),
        ("http://paypal-security.fake.com/login", "Should be PHISHING"),
        ("https://wikipedia.org", "Should be SAFE"),
        ("http://bank-verify-account.phish.org/secure", "Should be PHISHING")
    ]
    
    for url, expected in test_urls:
        try:
            features = extract_features_from_url(url)
            prediction = best_model.predict([features])[0]
            probabilities = best_model.predict_proba([features])[0]
            
            result = "SAFE" if prediction == 1 else "PHISHING"
            confidence = max(probabilities)
            
            print(f"   {result:<9} ({confidence:.3f}) | {url} | {expected}")
            
        except Exception as e:
            print(f"   ERROR: {url} | {e}")
    
    # Detailed classification report for best model
    y_pred_best = best_model.predict(X_test)
    print(f"\n📊 Detailed Classification Report ({best_model_name}):")
    print(classification_report(y_test, y_pred_best, 
                              target_names=['Phishing', 'Legitimate']))
    
    return best_model, best_accuracy

if __name__ == "__main__":
    train_url_only_model()