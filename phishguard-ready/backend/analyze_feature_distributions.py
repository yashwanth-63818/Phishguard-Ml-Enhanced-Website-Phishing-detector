#!/usr/bin/env python3
"""
Analyze feature distributions from training data and compare to specific URLs
"""
import pandas as pd
import numpy as np
from my_features import extract_features_from_url


def name_features(n):
    # generate generic names f0..fN-1 when we don't have symbolic names
    return [f'f{i}' for i in range(n)]


def compute_dataset_stats(sample_size=20000):
    import os
    base = os.path.dirname(__file__)
    csv_path = os.path.join(base, 'phishing_data.csv')
    df = pd.read_csv(csv_path)
    if sample_size and sample_size < len(df):
        df = df.sample(n=sample_size, random_state=42)
    print(f"Using {len(df)} rows for analysis")

    X = []
    y = []
    for idx, row in df.iterrows():
        try:
            feats = extract_features_from_url(row['URL'])
            # ensure consistent feature length
            if len(X) > 0 and len(feats) != len(X[0]):
                continue
            X.append(feats)
            y.append(int(row['label']))
        except Exception as e:
            continue
    X = np.array(X)
    y = np.array(y)
    print(f"Extracted features shape: {X.shape}")

    FEATURE_NAMES = name_features(X.shape[1])

    stats = {}
    for cls in [0,1]:
        mask = (y==cls)
        cls_X = X[mask]
        stats[cls] = {
            'mean': np.mean(cls_X, axis=0),
            'std': np.std(cls_X, axis=0),
            'count': len(cls_X)
        }
    return stats


def analyze_urls(urls, stats):
    print('\nComparing URL features to class means (z-scores):')
    for url in urls:
        feats = np.array(extract_features_from_url(url))
        print('\nURL:', url)
        print('Features:')
        # derive feature names from stats (use class 1 as canonical)
        FEATURE_NAMES = name_features(len(feats))
        for i, name in enumerate(FEATURE_NAMES):
            print(f"  {name:20s}: {feats[i]:>8}")
        
        # compute z-scores relative to legitimate class (1)
        mean = stats[1]['mean']
        std = stats[1]['std']
        z = (feats - mean) / (std + 1e-9)
        print('\nZ-scores vs Legitimate (class=1) mean:')
        for i, name in enumerate(FEATURE_NAMES):
            print(f"  {name:20s}: {z[i]:6.2f}")


if __name__ == '__main__':
    stats = compute_dataset_stats(sample_size=30000)
    urls = [
        'https://google.com',
        'https://github.com',
        'https://wikipedia.org',
        'http://110.172.151.102/LMS/index.html',
        'http://paypal-security-update.fake.com/login'
    ]
    analyze_urls(urls, stats)
