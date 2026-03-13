import pandas as pd
import numpy as np
import pickle
import os
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import LabelEncoder
from sklearn.model_selection import train_test_split
from sklearn.impute import SimpleImputer

class NIDSEngine:
    def __init__(self, data_path="UNSW_NB15_training-set.csv", model_path="nids_model.pkl"):
        # Resolve paths relative to this script directory
        base_dir = os.path.dirname(os.path.abspath(__file__))
        self.data_path = os.path.join(base_dir, data_path)
        self.model_path = os.path.join(base_dir, model_path)
        
        self.model = None
        self.encoders = {}
        self.imputer = None
        self.required_columns = ['proto', 'state', 'service', 'dur', 'spkts', 'dpkts', 'sbytes', 'dbytes', 'rate']
        # We focus on a subset of columns that we can somewhat estimate or are critical.
        # Note: 'service', 'proto', 'state' are categorical.
        
    def train(self):
        print(f"Loading dataset from {self.data_path}...")
        try:
            df = pd.read_csv(self.data_path)
        except FileNotFoundError:
            print("Error: Dataset not found.")
            return False

        # 1. Feature Selection
        # We will use a subset for this proof-of-concept
        # We need specific columns.
        X = df[self.required_columns].copy() # Explicit copy to avoid warnings
        y = df['label'] # 0=Normal, 1=Attack

        # 2. Preprocessing
        # Encode Categorical: proto, state, service
        cat_cols = ['proto', 'state', 'service']
        for col in cat_cols:
            le = LabelEncoder()
            # Fit on string values
            X[col] = X[col].astype(str)
            # Transform and assign back (pandas handles type change better with direct assignment)
            X[col] = le.fit_transform(X[col])
            self.encoders[col] = le
            
        # Impute missing if any (UNSW usually clean but good practice)
        self.imputer = SimpleImputer(strategy='mean')
        X = self.imputer.fit_transform(X)

        # 3. Train Model
        print("Training Random Forest Model...")
        self.model = RandomForestClassifier(n_estimators=50, max_depth=10, random_state=42)
        self.model.fit(X, y)
        
        print("Model trained successfully.")
        
        # 4. Save
        with open(self.model_path, 'wb') as f:
            pickle.dump({'model': self.model, 'encoders': self.encoders, 'imputer': self.imputer}, f)
        print(f"Model saved to {self.model_path}")
        return True

    def load_model(self):
        if not os.path.exists(self.model_path):
            return False
        try:
            with open(self.model_path, 'rb') as f:
                data = pickle.load(f)
                self.model = data['model']
                self.encoders = data['encoders']
                self.imputer = data['imputer']
            return True
        except Exception as e:
            print(f"Failed to load model: {e}")
            return False

    def predict(self, feature_dict):
        """
        Predicts if a flow is an attack.
        feature_dict: {'proto': 'tcp', 'state': 'FIN', ...}
        """
        if not self.model:
            return 0
            
        # Prepare input vector
        input_data = []
        for col in self.required_columns:
            val = feature_dict.get(col, 0)
            
            # handle categorical
            if col in self.encoders:
                le = self.encoders[col]
                try:
                    # Handle unknown labels by mapping to 'unknown' or closest
                    # For simplicity, if unknown, use distinct value or mode?
                    # We'll try to transform, if error (unseen label), default to 0
                    val = str(val)
                    if val in le.classes_:
                        val = le.transform([val])[0]
                    else:
                        val = 0 # Fallback
                except:
                    val = 0
            
            input_data.append(val)
            
        # Reshape and Predict
        # Use DataFrame to avoid "X does not have valid feature names" warning
        df_input = pd.DataFrame([input_data], columns=self.required_columns)
        
        if self.imputer:
             # Imputer was trained on DataFrame, so it expects feature names
             vector = self.imputer.transform(df_input)
        else:
             vector = df_input.values
             
        prob = self.model.predict_proba(vector)[0][1] # Probability of class 1 (Attack)
        return prob

if __name__ == "__main__":
    engine = NIDSEngine()
    engine.train()
