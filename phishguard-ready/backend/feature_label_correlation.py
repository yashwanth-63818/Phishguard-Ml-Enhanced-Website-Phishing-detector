#!/usr/bin/env python3
import os
import pandas as pd
import numpy as np
from my_features import extract_features_from_url

BASE = os.path.dirname(__file__)
CSV = os.path.join(BASE, 'phishing_data.csv')


def sample_features(n=20000):
    df = pd.read_csv(CSV)
    df = df.sample(n=min(n, len(df)), random_state=42)
    X = []
    y = []
    for _, row in df.iterrows():
        try:
            feats = extract_features_from_url(row['URL'])
            X.append(feats)
            y.append(int(row['label']))
        except:
            continue
    X = np.array(X)
    y = np.array(y)
    print(f"Extracted {X.shape[0]} samples, {X.shape[1]} features")
    return X, y


def main():
    X, y = sample_features(30000)
    cols = [f'f{i}' for i in range(X.shape[1])]
    dfX = pd.DataFrame(X, columns=cols)
    dfX['label'] = y

    corr = dfX.corr()['label'].drop('label').sort_values(key=lambda s: s.abs(), ascending=False)
    print('\nFeature correlations with label (abs desc):')
    for name, val in corr.items():
        print(f"  {name}: {val:.4f}")

if __name__ == '__main__':
    main()
