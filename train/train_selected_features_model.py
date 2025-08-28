import os
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, accuracy_score
import joblib

# Paths
input_csv = os.path.join(os.path.dirname(__file__), 'selected_features_labels.csv')
model_path = os.path.join(os.path.dirname(__file__), '../models/phishing_model.joblib')

# Load data
print(f"Loading data from {input_csv}")
df = pd.read_csv(input_csv)

# Features and label
feature_cols = [
    'num_subdomains', 'brand_in_subdomain', 'bitsquatting', 'typosquatting',
    'is_shortener', 'homoglyph', 'is_file_sharing', 'is_suspicious_tld'
]
X = df[feature_cols].values
y = df['label'].map({'phishing': 1, 'safe': 0})

# Print and drop invalid labels
invalid_labels = df.loc[y.isna(), 'label'].unique()
if len(invalid_labels) > 0:
    print("Invalid labels found and removed:", invalid_labels)
valid = ~y.isna()
X = X[valid]
y = y[valid].astype(int)

# Train/test split
X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42, stratify=y)

# Train model
clf = RandomForestClassifier(n_estimators=100, random_state=42, class_weight='balanced')
clf.fit(X_train, y_train)

# Evaluate
y_pred = clf.predict(X_test)
print("Accuracy:", accuracy_score(y_test, y_pred))
print(classification_report(y_test, y_pred, target_names=['safe', 'phishing']))

# Save model
os.makedirs(os.path.dirname(model_path), exist_ok=True)
joblib.dump(clf, model_path)
print(f"Model saved to {model_path}") 