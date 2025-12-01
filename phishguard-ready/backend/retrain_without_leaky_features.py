#!/usr/bin/env python3
"""
Retrain a model excluding highly-leaky features (indices 14 and 21) and test on manual URLs.
"""
import os
import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix
from my_features import extract_features_from_url

BASE = os.path.dirname(__file__)
CSV = os.path.join(BASE, 'phishing_data.csv')
MODEL_OUT = os.path.join(BASE, 'phishing_model.pkl')
BACKUP = os.path.join(BASE, 'phishing_model_backup.pkl')

# features to drop (based on previous analysis) - zero-indexed
DROP_INDICES = [14, 21]


def build_dataset(sample_size=50000):
    df = pd.read_csv(CSV)
    df = df.sample(n=min(sample_size, len(df)), random_state=42)
    X = []
    y = []
    for _, row in df.iterrows():
        try:
            feats = extract_features_from_url(row['URL'])
            # ensure length
            X.append(feats)
            y.append(int(row['label']))
        except:
            continue
    X = np.array(X)
    y = np.array(y)
    print(f"Dataset: {X.shape[0]} samples, {X.shape[1]} features")
    return X, y


def drop_features(X, drop_indices):
    keep = [i for i in range(X.shape[1]) if i not in drop_indices]
    return X[:, keep], keep


def train_and_evaluate():
    X, y = build_dataset(40000)
    X_dropped, kept = drop_features(X, DROP_INDICES)
    print(f"Training with features kept: {kept}")

    X_train, X_test, y_train, y_test = train_test_split(X_dropped, y, test_size=0.2, random_state=42, stratify=y)
    model = RandomForestClassifier(n_estimators=200, random_state=42, n_jobs=-1)
    model.fit(X_train, y_train)

    y_pred = model.predict(X_test)
    acc = accuracy_score(y_test, y_pred)
    print(f"Test accuracy (no-leaky-features): {acc:.4f}")
    print(classification_report(y_test, y_pred, target_names=['Phishing','Legitimate']))
    print('Confusion matrix:\n', confusion_matrix(y_test, y_pred))

    # Manual test cases
    test_cases = [
        ("https://google.com", 1),
        ("https://github.com", 1),
        ("https://wikipedia.org", 1),
        ("http://paypal-security-update.fake.com/login", 0),
        ("https://amazon-prize-winner.scam.tk/claim", 0),
        ("http://bank-verify-account.phish.org/secure", 0),
        ("http://110.172.151.102/LMS/index.html", 1),
    ]

    correct = 0
    print('\nManual tests:')
    for url, expected in test_cases:
        feats = np.array(extract_features_from_url(url))
        feats = feats[kept]
        pred = model.predict([feats])[0]
        probs = model.predict_proba([feats])[0]
        ok = pred == expected
        correct += int(ok)
        print(f"  {url}\n    pred={pred} probs={probs} expected={expected} -> {'OK' if ok else 'WRONG'}")

    manual_acc = correct / len(test_cases)
    print(f"Manual accuracy: {manual_acc:.2%} ({correct}/{len(test_cases)})")

    # If manual accuracy improved to >70%, save model (backup previous)
    if manual_acc >= 0.7:
        if os.path.exists(MODEL_OUT):
            os.replace(MODEL_OUT, BACKUP)
            print(f"Backed up previous model to {BACKUP}")
        joblib.dump(model, MODEL_OUT)
        print(f"Saved new model to {MODEL_OUT}")
    else:
        print("Manual accuracy insufficient. Not saving model.")

if __name__ == '__main__':
    train_and_evaluate()
