#!/usr/bin/env python3
import joblib
import os
from my_features import extract_features_from_url

MODEL_PATH = os.path.join(os.path.dirname(__file__), 'phishing_model.pkl')


def load_model(path):
    if not os.path.exists(path):
        raise FileNotFoundError(f"Model file not found: {path}")
    model = joblib.load(path)
    return model


def main():
    model = load_model(MODEL_PATH)
    print(f"Loaded model: {type(model).__name__}")

    # Try to show feature importances if available
    if hasattr(model, 'feature_importances_'):
        importances = model.feature_importances_
        print('\nFeature importances:')
        for i, imp in enumerate(importances):
            print(f"  f{i}: {imp:.6f}")
    else:
        print('Model has no attribute feature_importances_ (maybe a pipeline or non-tree model)')

    # Test some URLs
    urls = [
        'https://google.com',
        'https://github.com',
        'https://wikipedia.org',
        'http://110.172.151.102/LMS/index.html',
        'http://paypal-security-update.fake.com/login'
    ]

    print('\nPredictions and probabilities for sample URLs:')
    for url in urls:
        feats = extract_features_from_url(url)
        try:
            probs = model.predict_proba([feats])[0]
            pred = model.predict([feats])[0]
            print(f"\nURL: {url}")
            print(f"  Prediction: {pred}  probs: {probs}")
            print(f"  Features (first 10): {feats[:10]}")
        except Exception as e:
            print(f"  Model prediction failed for {url}: {e}")

if __name__ == '__main__':
    main()
