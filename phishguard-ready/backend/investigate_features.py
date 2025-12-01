#!/usr/bin/env python3
"""
Investigate feature engineering problems by printing different feature extraction results and dataset samples.
"""
import os
import pandas as pd
import numpy as np
import re
from my_features import extract_features_from_url

BASE = os.path.dirname(__file__)
CSV = os.path.join(BASE, 'phishing_data.csv')


def analyze_specific_samples():
    """
    Look at rows where manual knowledge disagrees with labels.
    """
    df = pd.read_csv(CSV)
    print(f"Dataset size: {len(df)}")
    
    # Take sample containing known legitimate domains
    legit_samples = df[df['URL'].str.contains('google|github|wikipedia|microsoft|amazon', case=False, na=False)].head(20)
    print(f"\nSamples with known legitimate domains:")
    for _, row in legit_samples.iterrows():
        print(f"  URL: {row['URL'][:60]:<60} | label={row['label']} | filename={row.get('FILENAME', 'N/A')[:30]}")
        try:
            feats = extract_features_from_url(row['URL'])
            # Show suspicious/leak features
            print(f"    f14={feats[14]:.2f}, f21={feats[21]:.2f}")
        except Exception as e:
            print(f"    Error: {e}")
    
    # Look for pattern in features 14 and 21 values
    df_sample = df.sample(n=2000, random_state=42)
    print("\nInvestigating features 14 (NoOfDegitsInURL) and 21 (IsHTTPS) in dataset sample:")
    
    legit_count = phish_count = 0
    f14_legit = f14_phish = f21_legit = f21_phish = []
    
    for _, row in df_sample.iterrows():
        try:
            feats = extract_features_from_url(row['URL'])
            label = row['label']
            
            if label == 1:  # legitimate
                legit_count += 1
                f14_legit.append(feats[14])
                f21_legit.append(feats[21])
            else:  # phishing
                phish_count += 1
                f14_phish.append(feats[14])
                f21_phish.append(feats[21])
        except:
            continue
    
    print(f"\nFeature patterns:")
    print(f"  Processed {legit_count} legit + {phish_count} phish URLs")
    
    f14_legit = np.array(f14_legit)
    f14_phish = np.array(f14_phish)
    f21_legit = np.array(f21_legit)
    f21_phish = np.array(f21_phish)
    
    print(f"  f14 (NoOfDigitsInURL):")
    print(f"    Legit: mean={f14_legit.mean():.3f}, std={f14_legit.std():.3f}, min={f14_legit.min()}, max={f14_legit.max()}")
    print(f"    Phish: mean={f14_phish.mean():.3f}, std={f14_phish.std():.3f}, min={f14_phish.min()}, max={f14_phish.max()}")
    
    print(f"  f21 (IsHTTPS):")
    print(f"    Legit: mean={f21_legit.mean():.3f} ({np.sum(f21_legit==1)}/{len(f21_legit)} have HTTPS)")
    print(f"    Phish: mean={f21_phish.mean():.3f} ({np.sum(f21_phish==1)}/{len(f21_phish)} have HTTPS)")
    
    print("\nManual URL predictions:")
    urls = [
        'https://google.com',
        'https://github.com',
        'http://paypal-security-update.fake.com/login'
    ]
    
    for url in urls:
        feats = extract_features_from_url(url)
        print(f"\n{url}:")
        print(f"  Full features: {feats}")
        print(f"  f14 (digits): {feats[14]} | f21 (HTTPS): {feats[21]}")


if __name__ == '__main__':
    analyze_specific_samples()