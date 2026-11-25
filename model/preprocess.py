import pandas as pd
import numpy as np
from sklearn.preprocessing import StandardScaler, OneHotEncoder
from sklearn.compose import ColumnTransformer
from sklearn.pipeline import Pipeline
from sklearn.impute import SimpleImputer

NUMERIC_FEATURES = ["tenure", "MonthlyCharges", "TotalCharges", "SeniorCitizen"]

BINARY_FEATURES = [
    "gender", "Partner", "Dependents", "PhoneService", "PaperlessBilling",
]

MULTI_FEATURES = [
    "MultipleLines", "InternetService", "OnlineSecurity", "OnlineBackup",
    "DeviceProtection", "TechSupport", "StreamingTV", "StreamingMovies",
    "Contract", "PaymentMethod",
]

ALL_CATEGORICAL = BINARY_FEATURES + MULTI_FEATURES


def build_preprocessor() -> ColumnTransformer:
    numeric_pipeline = Pipeline(steps=[
        ("imputer", SimpleImputer(strategy="median")),
        ("scaler", StandardScaler()),
    ])
    categorical_pipeline = Pipeline(steps=[
        ("imputer", SimpleImputer(strategy="most_frequent")),
        ("onehot", OneHotEncoder(handle_unknown="ignore", sparse_output=False)),
    ])
    return ColumnTransformer(
        transformers=[
            ("num", numeric_pipeline, NUMERIC_FEATURES),
            ("cat", categorical_pipeline, ALL_CATEGORICAL),
        ],
        remainder="drop",
    )


def clean_dataframe(df: pd.DataFrame) -> pd.DataFrame:
    df = df.copy()
    df.columns = [c.strip() for c in df.columns]
    df["TotalCharges"] = pd.to_numeric(df["TotalCharges"], errors="coerce")
    df["TotalCharges"] = df["TotalCharges"].fillna(df["MonthlyCharges"])
    df["SeniorCitizen"] = df["SeniorCitizen"].astype(int)
    df["Churn"] = df["Churn"].map({"Yes": 1, "No": 0})
    df = df.dropna(subset=["Churn"])
    return df


def dataframe_from_form(form: dict) -> pd.DataFrame:
    row = {
        "gender": form["gender"],
        "SeniorCitizen": int(form["senior_citizen"]),
        "Partner": form["partner"],
        "Dependents": form["dependents"],
        "tenure": float(form["tenure"]),
        "PhoneService": form["phone_service"],
        "MultipleLines": form["multiple_lines"],
        "InternetService": form["internet_service"],
        "OnlineSecurity": form["online_security"],
        "OnlineBackup": form["online_backup"],
        "DeviceProtection": form["device_protection"],
        "TechSupport": form["tech_support"],
        "StreamingTV": form["streaming_tv"],
        "StreamingMovies": form["streaming_movies"],
        "Contract": form["contract"],
        "PaperlessBilling": form["paperless_billing"],
        "PaymentMethod": form["payment_method"],
        "MonthlyCharges": float(form["monthly_charges"]),
        "TotalCharges": float(form["total_charges"]),
    }
    return pd.DataFrame([row])