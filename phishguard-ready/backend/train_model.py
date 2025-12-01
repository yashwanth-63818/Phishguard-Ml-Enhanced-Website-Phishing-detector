import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score
from sklearn.ensemble import RandomForestClassifier
from sklearn.tree import DecisionTreeClassifier
from xgboost import XGBClassifier
import joblib
import numpy as np
from my_features import extract_features_from_url

df = pd.read_csv("phishing_data.csv")

# Use the same feature extraction function for consistency
X = df['URL'].apply(extract_features_from_url).tolist()
y = df['label']

X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)

# Train multiple models for comparison
models = {}
accuracies = {}

# 1. Decision Tree (existing model)
print("\n🌳 Training Decision Tree Classifier...")
dt_model = DecisionTreeClassifier(
    max_depth=6,           # Limit depth significantly
    min_samples_split=100, # Require many samples to split
    min_samples_leaf=50,   # Require many samples in leaves
    max_features='sqrt',   # Limit features used
    random_state=42
)
dt_model.fit(X_train, y_train)
y_pred_dt = dt_model.predict(X_test)
accuracy_dt = accuracy_score(y_test, y_pred_dt)
models['decision_tree'] = dt_model
accuracies['decision_tree'] = accuracy_dt
print(f"✅ Decision Tree Accuracy: {accuracy_dt:.4f}")

# 2. XGBoost Classifier (improved parameters for better accuracy and compatibility)
print("\n🚀 Training XGBoost Classifier...")
xgb_model = XGBClassifier(
    n_estimators=200,      # More trees for better learning
    max_depth=4,           # Slightly shallower to prevent overfitting
    learning_rate=0.05,    # Slower learning for better generalization
    subsample=0.9,         # Higher subsample ratio
    colsample_bytree=0.9,  # Higher feature ratio
    min_child_weight=3,    # Minimum sum of weights in child
    gamma=0.1,             # Minimum loss reduction for split
    reg_alpha=0.01,        # L1 regularization
    reg_lambda=0.01,       # L2 regularization
    random_state=42,
    eval_metric='logloss',
    scale_pos_weight=1,    # Balance classes
    use_label_encoder=False,  # Fix compatibility issue
    verbosity=0            # Reduce warnings
)
xgb_model.fit(X_train, y_train)
y_pred_xgb = xgb_model.predict(X_test)
accuracy_xgb = accuracy_score(y_test, y_pred_xgb)
models['xgboost'] = xgb_model
accuracies['xgboost'] = accuracy_xgb
print(f"✅ XGBoost Accuracy: {accuracy_xgb:.4f}")

# 3. Random Forest for comparison
print("\n🌲 Training Random Forest Classifier...")
rf_model = RandomForestClassifier(
    n_estimators=50,
    max_depth=6,
    min_samples_split=100,
    min_samples_leaf=50,
    max_features='sqrt',
    random_state=42
)
rf_model.fit(X_train, y_train)
y_pred_rf = rf_model.predict(X_test)
accuracy_rf = accuracy_score(y_test, y_pred_rf)
models['random_forest'] = rf_model
accuracies['random_forest'] = accuracy_rf
print(f"✅ Random Forest Accuracy: {accuracy_rf:.4f}")

# Select the best model
best_model_name = max(accuracies, key=accuracies.get)
best_model = models[best_model_name]
best_accuracy = accuracies[best_model_name]

print(f"\n🏆 Best performing model: {best_model_name.replace('_', ' ').title()}")
print(f"🎯 Best accuracy: {best_accuracy:.4f}")

# Save the best model
joblib.dump(best_model, "phishing_model.pkl")
print(f"✅ Best model ({best_model_name}) saved as phishing_model.pkl")

# Also save all models for comparison
for model_name, model in models.items():
    joblib.dump(model, f"phishing_model_{model_name}.pkl")
    print(f"✅ {model_name.replace('_', ' ').title()} model saved as phishing_model_{model_name}.pkl")

# Print model comparison summary
print("\n📊 Model Comparison Summary:")
print("-" * 40)
for model_name, accuracy in sorted(accuracies.items(), key=lambda x: x[1], reverse=True):
    print(f"{model_name.replace('_', ' ').title():<20}: {accuracy:.4f}")
print("-" * 40)
