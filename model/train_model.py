import os
import joblib
import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.linear_model import LogisticRegression
from sklearn.tree import DecisionTreeClassifier
from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score, f1_score,
    roc_auc_score, confusion_matrix,
)
from config import Config
from model.preprocess import build_preprocessor, clean_dataframe


MODELS = {
    "LogisticRegression": LogisticRegression(max_iter=2000, class_weight="balanced", random_state=42),
    "DecisionTree": DecisionTreeClassifier(max_depth=8, class_weight="balanced", random_state=42),
    "RandomForest": RandomForestClassifier(
        n_estimators=200, max_depth=12, class_weight="balanced", random_state=42, n_jobs=-1
    ),
    "GradientBoosting": GradientBoostingClassifier(n_estimators=200, random_state=42),
}


def load_dataset(path: str) -> pd.DataFrame:
    if not os.path.exists(path):
        raise FileNotFoundError(
            f"Dataset not found at {path}. Place the IBM Telco Customer Churn CSV there."
        )
    df = pd.read_csv(path)
    required = {
        "gender", "SeniorCitizen", "Partner", "Dependents", "tenure",
        "PhoneService", "MultipleLines", "InternetService", "OnlineSecurity",
        "OnlineBackup", "DeviceProtection", "TechSupport", "StreamingTV",
        "StreamingMovies", "Contract", "PaperlessBilling", "PaymentMethod",
        "MonthlyCharges", "TotalCharges", "Churn",
    }
    missing = required - set(df.columns)
    if missing:
        raise ValueError(f"Dataset missing columns: {sorted(missing)}")
    return clean_dataframe(df)


def evaluate_model(model, X_test, y_test) -> dict:
    y_pred = model.predict(X_test)
    y_proba = model.predict_proba(X_test)[:, 1]
    return {
        "accuracy": accuracy_score(y_test, y_pred),
        "precision": precision_score(y_test, y_pred, zero_division=0),
        "recall": recall_score(y_test, y_pred, zero_division=0),
        "f1": f1_score(y_test, y_pred, zero_division=0),
        "roc_auc": roc_auc_score(y_test, y_proba),
        "confusion_matrix": confusion_matrix(y_test, y_pred).tolist(),
    }


def train_and_select() -> dict:
    df = load_dataset(Config.DATASET_PATH)
    X = df.drop(columns=["Churn"])
    y = df["Churn"].values

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    results = {}
    best_name = None
    best_model = None
    best_score = -1.0

    for name, clf in MODELS.items():
        pipe = __import__("sklearn.pipeline", fromlist=["Pipeline"]).Pipeline(
            steps=[("prep", build_preprocessor()), ("clf", clf)]
        )
        pipe.fit(X_train, y_train)
        metrics = evaluate_model(pipe, X_test, y_test)
        results[name] = metrics
        if metrics["roc_auc"] > best_score:
            best_score = metrics["roc_auc"]
            best_name = name
            best_model = pipe

    os.makedirs(os.path.dirname(Config.MODEL_PATH), exist_ok=True)
    joblib.dump({"pipeline": best_model, "name": best_name}, Config.MODEL_PATH)
    joblib.dump({"features": list(X.columns)}, Config.SCALER_PATH)

    return {"best_model": best_name, "metrics": results}


if __name__ == "__main__":
    output = train_and_select()
    print("Best model:", output["best_model"])
    for name, m in output["metrics"].items():
        print(f"\n{name}")
        for k, v in m.items():
            print(f"  {k}: {v}")