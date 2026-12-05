"""
SmartGuard AI - ML Model Training Pipeline
1. Incident NLP Classifier (TF-IDF + Logistic Regression / Naive Bayes)
2. Campus Safety Risk & Hotspot Predictor (Random Forest Classifier)
"""

import os
import joblib
import numpy as np
import pandas as pd
from pathlib import Path
from sklearn.pipeline import Pipeline
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import OneHotEncoder
from sklearn.compose import ColumnTransformer

# Paths
BASE_DIR = Path(__file__).resolve().parent
MODELS_DIR = BASE_DIR / 'models'
MODELS_DIR.mkdir(parents=True, exist_ok=True)

# -------------------------------------------------------------
# 1. INCIDENT NLP CLASSIFIER DATASET & TRAINING
# -------------------------------------------------------------
INCIDENT_TRAINING_DATA = [
    # MEDICAL
    ("Student suddenly collapsed on the floor in 2nd floor corridor, unconscious and unresponsive", "MEDICAL", "CRITICAL"),
    ("Severe asthma attack in seminar hall, student struggling to breathe", "MEDICAL", "CRITICAL"),
    ("Student experiencing severe chest pain and dizziness in cafeteria", "MEDICAL", "CRITICAL"),
    ("Profuse bleeding after deep cut from broken glass beaker in chemistry lab", "MEDICAL", "CRITICAL"),
    ("Student fainted during morning physical training session on the ground", "MEDICAL", "HIGH"),
    ("Allergic reaction to food, facial swelling and difficulty swallowing", "MEDICAL", "CRITICAL"),
    ("High fever, vomiting, and dehydration in North Hostel room 204", "MEDICAL", "MEDIUM"),
    ("Seizure episode witnessed near the main entrance steps", "MEDICAL", "CRITICAL"),
    ("Diabetic student feels faint and disoriented, needs immediate glucose or medical assistance", "MEDICAL", "HIGH"),

    # ACCIDENT
    ("Two-wheeler slipped on wet gravel road near sports complex, rider has fractured wrist", "ACCIDENT", "HIGH"),
    ("Student fell down the central staircase, head injury and bleeding", "ACCIDENT", "CRITICAL"),
    ("Bicycle collision with delivery van at north gate crossroad, leg injured", "ACCIDENT", "HIGH"),
    ("Heavy metal door slammed on student's fingers, severe fracture and pain", "ACCIDENT", "HIGH"),
    ("Gym equipment malfunctioned, barbell dropped on foot causing deep injury", "ACCIDENT", "HIGH"),
    ("Slip and fall in the cafeteria, back injury, unable to stand", "ACCIDENT", "HIGH"),
    ("Minor collision between two campus shuttle golf carts near library", "ACCIDENT", "LOW"),

    # FIRE
    ("Thick black smoke and flames pouring out of electrical substation near workshop", "FIRE", "CRITICAL"),
    ("Chemical fire ignited on workbench in organic chemistry lab 3, fire alarm sounding", "FIRE", "CRITICAL"),
    ("Smell of burning rubber and sparking wires in 3rd floor server room", "FIRE", "HIGH"),
    ("Dry grass caught fire near hostel boundary fence, spreading towards parking", "FIRE", "HIGH"),
    ("Microwave oven catching fire in hostel pantry room", "FIRE", "HIGH"),
    ("Smoke detected in basement archive storage area", "FIRE", "HIGH"),
    ("Small trash can fire behind the cafeteria kitchen", "FIRE", "MEDIUM"),

    # HARASSMENT
    ("Group of unknown men harassing and stalking female students near back gate after dark", "HARASSMENT", "HIGH"),
    ("Individual repeatedly following female student from library to hostel block", "HARASSMENT", "HIGH"),
    ("Verbal abuse, aggressive intimidation, and threats outside auditorium", "HARASSMENT", "HIGH"),
    ("Inappropriate physical contact and obscene comments made at bus stop", "HARASSMENT", "HIGH"),
    ("Someone peeping through hostel ground floor windows and knocking repeatedly", "HARASSMENT", "CRITICAL"),
    ("Cyber harassment and threatening messages sent targeting student council members", "HARASSMENT", "MEDIUM"),
    ("Stalking behavior noticed around girls hostel perimeter path", "HARASSMENT", "HIGH"),

    # SUSPICIOUS
    ("Unidentified individual without visitor badge wandering inside residential quarters", "SUSPICIOUS", "HIGH"),
    ("Suspicious unattended backpack left under bench in main auditorium for over two hours", "SUSPICIOUS", "HIGH"),
    ("Masked person trying door handles of locked classrooms on 4th floor", "SUSPICIOUS", "HIGH"),
    ("Drone flying at low altitude directly outside hostel balcony windows at night", "SUSPICIOUS", "MEDIUM"),
    ("Unknown vehicle parked with engine idling near perimeter fence for past 3 hours", "SUSPICIOUS", "MEDIUM"),
    ("Trespasser seen jumping the boundary wall near sports pavilion after midnight", "SUSPICIOUS", "HIGH"),
    ("Someone attempting to pick the lock of the departmental examination store", "SUSPICIOUS", "CRITICAL"),

    # THEFT
    ("MacBook laptop stolen from study desk in 1st floor reading room while owner stepped away", "THEFT", "MEDIUM"),
    ("Bicycle cable lock cut and mountain bike stolen from rack outside science block", "THEFT", "LOW"),
    ("Wallet, phone, and gold chain stolen from athletic locker during basketball practice", "THEFT", "MEDIUM"),
    ("Projector and audiovisual cables removed from lecture hall 102 overnight", "THEFT", "MEDIUM"),
    ("Break-in into faculty office, drawer locks forced and camera equipment missing", "THEFT", "HIGH"),
    ("Hostel room entered while occupant was showering, cash and smartwatch taken", "THEFT", "MEDIUM"),

    # INFRASTRUCTURE
    ("Total power outage on south pathway, streetlights not working, path pitch dark and unsafe", "INFRASTRUCTURE", "MEDIUM"),
    ("Overhead concrete slab loose and crumbling above main entrance doorway", "INFRASTRUCTURE", "HIGH"),
    ("High voltage live electric wire snapped and hanging at chest height near pathway", "INFRASTRUCTURE", "CRITICAL"),
    ("Water main burst causing severe flooding and slippery moss on walking bridge", "INFRASTRUCTURE", "MEDIUM"),
    ("Emergency exit door in library jammed shut and padlock rusted", "INFRASTRUCTURE", "HIGH"),
    ("Broken security gate lock allows unrestricted entry from highway", "INFRASTRUCTURE", "HIGH"),
    ("Deep open manhole without warning sign or cover on sports field edge", "INFRASTRUCTURE", "HIGH"),

    # OTHER
    ("Lost campus identity card and wallet containing room keys", "OTHER", "LOW"),
    ("Excessive noise and loud music from hostel courtyard after 11 PM quiet hours", "OTHER", "LOW"),
    ("Stray dogs behaving aggressively near mess entrance", "OTHER", "MEDIUM"),
    ("Water cooler leaking clean water onto corridor floor", "OTHER", "LOW"),
    ("Forgot room key inside dormitory, locked out", "OTHER", "LOW"),
]


def train_incident_classifier():
    print("Training Incident NLP Classifier...")
    df = pd.DataFrame(INCIDENT_TRAINING_DATA, columns=['text', 'category', 'severity'])

    # Pipeline for category classification
    category_pipeline = Pipeline([
        ('tfidf', TfidfVectorizer(ngram_range=(1, 2), min_df=1, sublinear_tf=True)),
        ('clf', LogisticRegression(max_iter=1000, C=5.0, random_state=42))
    ])

    category_pipeline.fit(df['text'], df['category'])

    # Pipeline for severity classification
    severity_pipeline = Pipeline([
        ('tfidf', TfidfVectorizer(ngram_range=(1, 2), min_df=1, sublinear_tf=True)),
        ('clf', LogisticRegression(max_iter=1000, C=5.0, random_state=42))
    ])

    severity_pipeline.fit(df['text'], df['severity'])

    # Save models
    joblib.dump(category_pipeline, MODELS_DIR / 'incident_category_model.joblib')
    joblib.dump(severity_pipeline, MODELS_DIR / 'incident_severity_model.joblib')
    print("Incident NLP models saved successfully!")


# -------------------------------------------------------------
# 2. CAMPUS SAFETY RISK & HOTSPOT PREDICTOR
# -------------------------------------------------------------
def generate_synthetic_campus_risk_data():
    """
    Simulates realistic campus safety risk patterns based on:
    - Zone Code (Library, Parking, Back Gate, Hostel, etc.)
    - Hour of Day (0-23)
    - Is Weekend (0 or 1)
    - Lighting Rating (1-5)
    - Historical Incident Density
    """
    np.random.seed(42)
    zones = [
        # (zone_code, base_risk_weight, avg_lighting)
        ('ZONE_BACK_GATE', 0.85, 2),      # High base risk, isolated, poor lighting
        ('ZONE_PARK_SOUTH', 0.65, 2),     # Medium-high, dark at night
        ('ZONE_HOSTEL_NORTH', 0.45, 3),   # Active, medium risk late night
        ('ZONE_SPORTS_ARENA', 0.50, 2),   # Open, deserted at night
        ('ZONE_LIB', 0.20, 5),            # Safe, well-lit, CCTV
        ('ZONE_ACAD_MAIN', 0.25, 5),      # Busy, secure
        ('ZONE_CAFE', 0.15, 4),           # High crowd, generally safe
    ]

    records = []
    for zone_code, base_weight, default_light in zones:
        for hour in range(24):
            for is_weekend in [0, 1]:
                for _ in range(15):  # Multiple historical observations
                    # Lighting drops after 18:00 until 06:00
                    is_night = 1 if (hour >= 19 or hour <= 5) else 0
                    lighting = max(1, default_light - (2 if is_night else 0) + np.random.choice([-1, 0, 1], p=[0.2, 0.6, 0.2]))
                    lighting = min(5, max(1, lighting))

                    # Crowd density: high during day, low at night
                    if 9 <= hour <= 17:
                        crowd = 4 + np.random.choice([-1, 0, 1], p=[0.2, 0.6, 0.2])
                    elif 18 <= hour <= 22:
                        crowd = 3 + np.random.choice([-1, 0, 1], p=[0.3, 0.5, 0.2])
                    else:
                        crowd = 1 + np.random.choice([0, 1], p=[0.8, 0.2])
                    crowd = min(5, max(1, crowd))

                    # Calculate risk probability
                    risk_score = (
                        base_weight * 0.45 +
                        is_night * 0.30 +
                        (5 - lighting) * 0.05 +
                        (5 - crowd) * 0.05 +
                        (0.1 if is_weekend and is_night else 0) +
                        np.random.normal(0, 0.05)
                    )
                    risk_score = max(0.05, min(0.98, risk_score))

                    if risk_score > 0.60:
                        risk_label = 'HIGH'
                    elif risk_score > 0.35:
                        risk_label = 'MEDIUM'
                    else:
                        risk_label = 'LOW'

                    records.append({
                        'zone_code': zone_code,
                        'hour_of_day': hour,
                        'is_weekend': is_weekend,
                        'lighting_rating': lighting,
                        'crowd_rating': crowd,
                        'risk_label': risk_label,
                        'risk_score': round(risk_score * 100, 1)
                    })

    return pd.DataFrame(records)


def train_hotspot_predictor():
    print("Training Campus Safety Risk & Hotspot Predictor...")
    df = generate_synthetic_campus_risk_data()

    features = ['zone_code', 'hour_of_day', 'is_weekend', 'lighting_rating', 'crowd_rating']
    X = df[features]
    y = df['risk_label']

    preprocessor = ColumnTransformer(
        transformers=[
            ('cat', OneHotEncoder(handle_unknown='ignore'), ['zone_code']),
            ('num', 'passthrough', ['hour_of_day', 'is_weekend', 'lighting_rating', 'crowd_rating'])
        ]
    )

    model_pipeline = Pipeline([
        ('preprocessor', preprocessor),
        ('clf', RandomForestClassifier(n_estimators=100, max_depth=8, random_state=42))
    ])

    model_pipeline.fit(X, y)

    # Save model and feature names
    joblib.dump(model_pipeline, MODELS_DIR / 'hotspot_risk_model.joblib')
    print("Campus Hotspot Risk model saved successfully!")


if __name__ == '__main__':
    train_incident_classifier()
    train_hotspot_predictor()
    print("All SmartGuard AI models trained and ready!")
