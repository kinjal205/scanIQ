"""Use a trained ScanIQ offline payload classifier on text samples."""
import argparse
import joblib

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default="models/sqli_payload_model.joblib")
    ap.add_argument("--text", required=True, help="Payload or input string to classify")
    args = ap.parse_args()
    model = joblib.load(args.model)
    pred = int(model.predict([args.text])[0])
    probs = model.predict_proba([args.text])[0]
    print("ML label:", "SQLi-like" if pred == 1 else "Benign-like")
    print("SQLi-like probability:", round(float(probs[1]), 4))
    print("Note: this predicts text pattern class only; it cannot confirm a live endpoint vulnerability.")

if __name__ == "__main__":
    main()
